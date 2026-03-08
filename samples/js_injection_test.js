const child_process = require("child_process");

function run(cmd) {
  child_process.exec(cmd); // should trigger injection pattern
}

function f(x) {
  return eval(x); // should trigger injection pattern
}

const API_KEY = "sk_live_1234567890abcdef"; // should trigger secret (optional)