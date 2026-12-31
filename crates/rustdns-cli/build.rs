fn main() {
    #[cfg(windows)]
    {
        let mut res = tauri_winres::WindowsResource::new();
        res.set("ProductName", "RustDNS");
        res.set("FileDescription", "RustDNS Headless CLI & Local MCP Server");
        res.set("OriginalFilename", "rustdns.exe");
        res.set("LegalCopyright", "Copyright (c) 4KAForever11 (MIT License)");
        let _ = res.compile();
    }
}
