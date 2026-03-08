use std::process::Command;

fn main() {
  Command::new("sh").arg("-c").arg("id").status().unwrap(); // should trigger injection pattern
}