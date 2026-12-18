fn main() {
    println!("cargo:rerun-if-changed=../../assets/icon.ico");
    #[cfg(windows)]
    {
        let ico = std::path::Path::new("../../assets/icon.ico");
        if ico.is_file() {
            let mut res = winres::WindowsResource::new();
            res.set_icon("../../assets/icon.ico");
            res.set("ProductName", "Obhod");
            res.set("FileDescription", "Obhod — Discord, Apex Legends, YouTube & Antigravity");
            if let Err(e) = res.compile() {
                println!("cargo:warning=winres skipped: {e}");
            }
        }
    }
}
