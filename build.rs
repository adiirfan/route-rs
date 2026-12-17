use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

use flate2::Compression;
use flate2::write::GzEncoder;

fn main() {
    println!("cargo:rerun-if-changed=src/webui/index.html");
    let html = fs::read("src/webui/index.html").expect("read src/webui/index.html");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_path = out_dir.join("webui_index.html.gz");
    let file = File::create(&out_path).expect("create webui_index.html.gz");
    let mut encoder = GzEncoder::new(file, Compression::best());
    encoder.write_all(&html).expect("gzip src/webui/index.html");
    encoder.finish().expect("finish gzip stream");
}
