//! Resolve local text includes before compiling the immutable rule set.
use super::local_rules::MAX_BYTES;
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};
fn local(path: &Path) -> Result<PathBuf, String> {
    let s = path.to_string_lossy();
    if s.starts_with(['\\', '/'])
        || s.chars().skip(2).any(|c| c == ':')
        || !path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("txt"))
    {
        return Err("仅支持本机 .txt 规则文件".into());
    }
    let path = fs::canonicalize(path).map_err(|e| format!("无法读取 {s} · {e}"))?;
    if !matches!(path.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::VerbatimDisk(_)|std::path::Prefix::Disk(_)))
        && cfg!(windows)
    {
        return Err("不支持网络路径".into());
    }
    Ok(path)
}
fn read(path: &Path) -> Result<String, String> {
    let f = fs::File::open(path).map_err(|e| e.to_string())?;
    if !f
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_BYTES as u64)
    {
        return Err("文件无效或超过 4 MiB".into());
    }
    let mut b = vec![];
    f.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|e| e.to_string())?;
    if b.len() > MAX_BYTES {
        return Err("文件超过 4 MiB".into());
    }
    let text = if let Some((enc, n)) = encoding_rs::Encoding::for_bom(&b) {
        enc.decode_without_bom_handling_and_without_replacement(&b[n..])
            .ok_or("文件编码有误")?
            .into_owned()
    } else if let Ok(s) = std::str::from_utf8(&b) {
        s.to_owned()
    } else {
        encoding_rs::GB18030
            .decode_without_bom_handling_and_without_replacement(&b)
            .ok_or("请将文件转换成 UTF-8")?
            .into_owned()
    };
    if text.contains('\0') {
        return Err("无效文本".into());
    }
    Ok(text)
}
fn reference(line: &str) -> Option<&str> {
    let rest = line.trim_start().strip_prefix('@')?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim();
    Some(if let Some(quoted) = rest.strip_prefix('"') {
        match quoted.split_once('"') {
            Some((file, tail)) if tail.trim().is_empty() || tail.trim_start().starts_with('#') => {
                file
            }
            _ => "",
        }
    } else {
        rest.split('#').next().unwrap_or_default().trim()
    })
}
fn plain(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
}
pub fn import(path: &Path) -> Result<String, String> {
    let path = local(path)?;
    let dir = plain(&path);
    let base = dir.parent().ok_or("缺少文件目录")?;
    let mut out = String::new();
    let mut count = 0;
    for l in read(&path)?.lines() {
        if let Some(rel) = reference(l) {
            if rel.is_empty() {
                return Err("外部文件路径为空或引号不匹配".into());
            }
            count += 1;
            if count > 64 {
                return Err("最多 64 个引用".into());
            }
            out.push_str(&format!("@ \"{}\"", base.join(rel).display()))
        } else {
            out.push_str(l)
        }
        out.push('\n');
        if out.len() > MAX_BYTES {
            return Err("导入后超过 4 MiB".into());
        }
    }
    Ok(out)
}
#[derive(Default)]
pub struct Expanded {
    pub text: String,
    pub sources: Vec<(usize, usize, String)>,
    bytes: usize,
    files: usize,
    lines: usize,
}
impl Expanded {
    pub fn expand(
        &mut self,
        text: &str,
        base: &Path,
        stack: &mut Vec<PathBuf>,
    ) -> Result<(), String> {
        self.bytes += text.len();
        if self.bytes > MAX_BYTES {
            return Err("合计超过 4 MiB".into());
        }
        for (i, l) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            if let Some(rel) = reference(l) {
                self.files += 1;
                if self.files > 64 || stack.len() >= 8 {
                    return Err("最多 64 个引用，嵌套最多 8 层".into());
                }
                let path = local(&base.join(rel)).map_err(|e| format!("第 {} 行 · {e}", i + 1))?;
                if stack.contains(&path) {
                    return Err(format!("循环引用 · {}", path.display()));
                }
                let parent = plain(&path);
                stack.push(path.clone());
                self.expand(&read(&path)?, parent.parent().ok_or("无效目录")?, stack)
                    .map_err(|e| format!("{} · {e}", path.display()))?;
                stack.pop();
            } else {
                self.lines += 1;
                if self.lines > 200000 {
                    return Err("合计行数超过 20 万".into());
                }
                if self.sources.is_empty()
                    || self
                        .sources
                        .last()
                        .is_some_and(|(start, idx, _)| self.lines - start + idx != i + 1)
                    || self.sources.last().is_some_and(|(_, _, src)| {
                        stack
                            .last()
                            .and_then(|p| p.file_name())
                            .unwrap_or_default()
                            .to_string_lossy()
                            != *src
                    })
                {
                    self.sources.push((
                        self.lines,
                        i + 1,
                        stack
                            .last()
                            .and_then(|p| p.file_name())
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned(),
                    ))
                }
                self.text.push_str(l);
                self.text.push('\n');
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn references_are_bounded_and_local() {
        assert_eq!(
            reference("@ \"目录 # 1/r.txt\" # ok"),
            Some("目录 # 1/r.txt")
        );
        assert_eq!(reference("@ \"broken.txt"), Some(""));
        assert!(local(Path::new(r"\\server\share\file.txt")).is_err());
        let base = std::env::temp_dir();
        let path = base.join(format!("rules-{}.txt", rand::random::<u64>()));
        let inc = format!("@ \"{}\"\n", path.display());
        fs::write(&path, [0xff, 0xfe, 78, 0, 88, 0]).unwrap();
        assert_eq!(import(&path).unwrap(), "NX\n");
        let mut expanded = Expanded::default();
        assert!(expanded
            .expand(&inc.repeat(65), &base, &mut vec![])
            .unwrap_err()
            .contains("64"));
        assert!(Expanded::default()
            .expand(&inc, &base, &mut vec![PathBuf::new(); 8])
            .is_err());
        fs::remove_file(&path).unwrap();
        assert!(Expanded::default()
            .expand(&inc, &base, &mut vec![])
            .is_err());
        assert!(Expanded::default()
            .expand(&"x".repeat(MAX_BYTES + 1), &base, &mut vec![])
            .is_err());
    }
}
