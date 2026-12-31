import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { FileUp, Search } from "lucide-react";
import "./local-rules.css";

type Config = { enabled: boolean; text: string };
const examples = [
  "127.0.0.1 *.test",
  "::1 *.dev.local",
  "CNAME api.test app.test",
  "NX /^ads?\\.example\\.org$",
].join("\n");
export function LocalRules({ running }: { running: boolean }) {
  const [saved, setSaved] = useState<Config>(),
    [draft, setDraft] = useState<Config>({ enabled: false, text: "" });
  const [host, setHost] = useState("api.test"),
    [type, setType] = useState(1),
    [busy, setBusy] = useState(false);
  const [error, fail] = useState(""),
    [notice, show] = useState(""),
    [drag, hover] = useState(false);

  useEffect(() => {
    let active = true;
    invoke<Config>("get_local_rules")
      .then((v) => {
        if (active) {
          setSaved(v);
          setDraft(v);
        }
      })
      .catch((e) => {
        if (active) fail(String(e));
      });
    return () => {
      active = false;
    };
  }, []);
  const dirty =
    saved && (draft.enabled !== saved.enabled || draft.text !== saved.text);
  function edit(v: Config) {
    setDraft(v);
    fail("");
    show("");
  }
  async function run(task: () => Promise<string>) {
    setBusy(true);
    fail("");
    show("");
    try {
      show(await task());
    } catch (e) {
      fail(String(e));
    } finally {
      setBusy(false);
    }
  }
  function append(text: string) {
    edit({
      ...draft,
      text: draft.text.trimEnd() + (draft.text.trim() ? "\n" : "") + text,
    });
  }
  function load(path: string | null) {
    if (!saved || busy) return;
    void run(async () => {
      const text = await invoke<string | null>("import_acrylic", { path });
      if (text === null) return "";
      append(text);
      return "已追加到草稿。请检查来源与引用路径，再保存。";
    });
  }
  const latest = useRef(load);
  latest.current = load;
  useEffect(() => {
    let live = true;
    const listener = import("@tauri-apps/api/webview")
      .then(({ getCurrentWebview }) =>
        getCurrentWebview().onDragDropEvent(({ payload }) => {
          if (!live) return;
          hover(payload.type === "enter" || payload.type === "over");
          if (payload.type === "drop") {
            if (payload.paths.length === 1) latest.current(payload.paths[0]);
            else fail("请一次选择一个 .txt 文件");
          }
        }),
      )
      .catch(() => undefined);
    return () => {
      live = false;
      void listener.then((off) => off?.());
    };
  }, []);
  const save = () =>
    run(async () => {
      await invoke("save_local_rules", { config: draft });
      setSaved(draft);
      return !draft.enabled
        ? "已保存，本地覆写已关闭"
        : running
          ? "规则已生效，无需重启代理"
          : "已保存，启动本地代理后生效";
    });
  return (
    <section
      className={"panel local-rules" + (drag ? " dropping" : "")}
      aria-label="本地覆写规则"
    >
      <div className="lr-row">
        <h2 className="panel-title">本地 DNS 覆写</h2>
        <label>
          <input
            type="checkbox"
            disabled={busy || !saved}
            checked={draft.enabled}
            onChange={(e) => edit({ ...draft, enabled: e.target.checked })}
          />{" "}
          启用本地覆写
        </label>
      </div>
      <div className="panel-sub">
        精确域名 → 通配符 → 正则 → 系统 Hosts →
        上游。只对经过本地代理的查询生效，不修改系统文件。
      </div>
      <div className="lr-row">
        <button
          className="btn"
          disabled={!saved || busy}
          onClick={() => load(null)}
        >
          <FileUp size={15} />
          导入 AcrylicHosts.txt
        </button>
        <span className="panel-sub">
          {drag ? "松开追加到草稿" : "也可拖入 .txt 文件"}
        </span>
        <button
          className="btn"
          disabled={!saved || busy}
          onClick={() => append(examples)}
        >
          插入示例
        </button>
      </div>
      <textarea
        aria-label="覆写规则"
        spellCheck={false}
        wrap="off"
        disabled={!saved || busy}
        value={draft.text}
        placeholder={examples}
        onChange={(e) => edit({ ...draft, text: e.target.value })}
      />
      <div className="lr-row">
        <span className="panel-sub">
          {dirty
            ? "有未保存的更改"
            : saved?.enabled
              ? running
                ? "已启用"
                : "等待代理启动"
              : "未启用"}
        </span>
        <button
          className="btn"
          disabled={!dirty || busy}
          onClick={() => saved && edit(saved)}
        >
          撤销更改
        </button>
        <button
          className="btn btn-primary"
          disabled={busy || !saved || (!dirty && !draft.enabled)}
          onClick={() => void save()}
        >
          {dirty || !saved?.enabled ? "保存并应用" : "重新加载引用"}
        </button>
      </div>
      <div className="lr-row lr-check">
        <input
          aria-label="测试域名"
          value={host}
          onChange={(e) => {
            setHost(e.target.value);
            show("");
          }}
          placeholder="输入测试域名"
        />
        <select
          aria-label="查询类型"
          value={type}
          onChange={(e) => {
            setType(Number(e.target.value));
            show("");
          }}
        >
          <option value={1}>A</option>
          <option value={28}>AAAA</option>
          <option value={5}>CNAME</option>
        </select>
        <button
          className="btn"
          disabled={!saved || busy || !host.trim()}
          onClick={() =>
            void run(() =>
              invoke<string>("preview_local_rules", {
                text: draft.text,
                host,
                qtype: type,
              }),
            )
          }
        >
          <Search size={14} />
          测试草稿
        </button>
      </div>
      {error ? (
        <div role="alert">{error}</div>
      ) : notice ? (
        <div role="status">{notice}</div>
      ) : null}
      <details>
        <summary>规则写法与导入说明</summary>
        <div className="panel-sub">
          每行填写 IP 和一个或多个域名，# 后为注释。* 匹配任意长度，?
          匹配一个字符，&gt;test.local 包含根域名与子域名。正则以 /
          开头，支持环视和反向引用。高级正则最多 64 条，每条最多回溯 1 万次。
          <br />
          使用 CNAME 别名 目标域名、NX 域名 或 FW 域名。FW
          跳过本地覆写。同级按文件顺序匹配，地址优先选择对应的 IP 版本。用 @
          文件名.txt 引用本机文件，导入时按原目录解析，手写相对路径从 RustDNS
          配置目录解析。最多 8 层、64 个引用，共 4
          MiB。外部文件修改后点击重新加载引用。
          <br />
          测试草稿只检查本地匹配，不发送 DNS
          查询。保存后可在实时查询日志查看命中行号。
        </div>
      </details>
    </section>
  );
}
