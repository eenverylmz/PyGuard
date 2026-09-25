import * as vscode from "vscode";

export const SECRET_KEY = "pyguard.geminiApiKey";

export async function ensureApiKey(context: vscode.ExtensionContext): Promise<string | undefined> {
  const cfg = vscode.workspace.getConfiguration("pyguard");
  const provider = cfg.get<string>("aiProvider", "ollama");
  if (provider === "ollama") return undefined;

  const enabled = cfg.get<boolean>("aiEnabled", false);
  if (!enabled) return undefined;

  const existing = await context.secrets.get(SECRET_KEY);
  if (existing) return existing;

  const input = await vscode.window.showInputBox({
    title: "PyGuard AI API Key",
    prompt: "Enter your Gemini API key to enable AI reports on save",
    password: true,
    ignoreFocusOut: true,
    placeHolder: "AIza... (Gemini API Key)",
  });

  if (!input) {
    vscode.window.showWarningMessage("PyGuard: AI is enabled but no API key was provided.");
    return undefined;
  }

  const key = input.trim();
  await context.secrets.store(SECRET_KEY, key);
  vscode.window.showInformationMessage("PyGuard: API key saved securely.");
  return key;
}

export async function setApiKey(context: vscode.ExtensionContext): Promise<void> {
  const input = await vscode.window.showInputBox({
    title: "PyGuard: Set API Key",
    prompt: "Enter your Gemini API key",
    password: true,
    ignoreFocusOut: true,
  });

  if (!input) return;

  await context.secrets.store(SECRET_KEY, input.trim());
  vscode.window.showInformationMessage("PyGuard: API key saved securely.");
}

export async function clearApiKey(context: vscode.ExtensionContext): Promise<void> {
  await context.secrets.delete(SECRET_KEY);
  vscode.window.showInformationMessage("PyGuard: API key cleared.");
}

export async function selectProvider(context: vscode.ExtensionContext): Promise<void> {
  const cfg = vscode.workspace.getConfiguration("pyguard");
  const current = cfg.get<string>("aiProvider", "ollama");
  const pick = await vscode.window.showQuickPick(
    [
      { label: "$(server) Ollama (Local)", description: "No API key needed.", value: "ollama" },
      { label: "$(cloud) Gemini (Cloud)", description: "Requires API key.", value: "gemini" },
    ],
    { title: "PyGuard: Select AI Provider", placeHolder: "Current: " + current },
  );
  if (!pick) return;
  await cfg.update("aiProvider", pick.value, vscode.ConfigurationTarget.Global);
  if (pick.value === "gemini") {
    if (!await context.secrets.get(SECRET_KEY)) {
      vscode.window.showInformationMessage("PyGuard: Gemini selected. Set your API key to use AI.");
    }
  } else {
    vscode.window.showInformationMessage("PyGuard: Ollama selected. Make sure Ollama is running.");
  }
}