import * as vscode from "vscode";

export interface CloudProvider {
  label: string;
  secret: string;  // SecretStorage name
  keyEnv: string;
  modelEnv: string;
  modelSetting: string;
  placeHolder: string;
}

export const CLOUD_PROVIDERS: Record<string, CloudProvider | undefined> = {
  gemini: {
    label: "Gemini", secret: "pyguard.geminiApiKey", keyEnv: "GEMINI_API_KEY",
    modelEnv: "GEMINI_MODEL", modelSetting: "geminiModel", placeHolder: "AIza... (Gemini API Key)",
  },
  openrouter: {
    label: "OpenRouter", secret: "pyguard.openrouterApiKey", keyEnv: "OPENROUTER_API_KEY",
    modelEnv: "PYGUARD_OPENROUTER_MODEL", modelSetting: "openrouterModel", placeHolder: "sk-or-... (OpenRouter API Key)",
  },
};

export function currentProvider(): string {
  return vscode.workspace.getConfiguration("pyguard").get<string>("aiProvider") || "ollama";
}

export async function ensureApiKey(context: vscode.ExtensionContext): Promise<string | undefined> {
  const cloud = CLOUD_PROVIDERS[currentProvider()];
  if (!cloud) return undefined;

  const enabled = vscode.workspace.getConfiguration("pyguard").get<boolean>("aiEnabled", false);
  if (!enabled) return undefined;

  const existing = await context.secrets.get(cloud.secret);
  if (existing) return existing;

  const input = await vscode.window.showInputBox({
    title: "PyGuard AI API Key",
    prompt: `Enter your ${cloud.label} API key to enable AI reports on save`,
    password: true,
    ignoreFocusOut: true,
    placeHolder: cloud.placeHolder,
  });

  if (!input) {
    vscode.window.showWarningMessage("PyGuard: AI is enabled but no API key was provided.");
    return undefined;
  }

  const key = input.trim();
  await context.secrets.store(cloud.secret, key);
  vscode.window.showInformationMessage("PyGuard: API key saved securely.");
  return key;
}

function currentCloudProvider(): CloudProvider | undefined {
  const provider = currentProvider();
  const cloud = CLOUD_PROVIDERS[provider];
  if (!cloud) {
    vscode.window.showInformationMessage(`PyGuard: provider '${provider}' has no API key. Select a cloud provider first.`);
  }
  return cloud;
}

export async function setApiKey(context: vscode.ExtensionContext): Promise<void> {
  const cloud = currentCloudProvider();
  if (!cloud) return;

  const input = await vscode.window.showInputBox({
    title: "PyGuard: Set API Key",
    prompt: `Enter your ${cloud.label} API key`,
    password: true,
    ignoreFocusOut: true,
    placeHolder: cloud.placeHolder,
  });

  if (!input) return;

  await context.secrets.store(cloud.secret, input.trim());
  vscode.window.showInformationMessage(`PyGuard: ${cloud.label} API key saved securely.`);
}

export async function clearApiKey(context: vscode.ExtensionContext): Promise<void> {
  const cloud = currentCloudProvider();
  if (!cloud) return;

  await context.secrets.delete(cloud.secret);
  vscode.window.showInformationMessage(`PyGuard: ${cloud.label} API key cleared.`);
}

export async function selectProvider(context: vscode.ExtensionContext): Promise<void> {
  const cfg = vscode.workspace.getConfiguration("pyguard");
  const pick = await vscode.window.showQuickPick(
    [
      { label: "$(server) Ollama (Local)", description: "No API key needed.", value: "ollama" },
      { label: "$(cloud) Gemini (Cloud)", description: "Requires API key.", value: "gemini" },
      { label: "$(cloud) OpenRouter (Cloud)", description: "Requires API key.", value: "openrouter" },
    ],
    { title: "PyGuard: Select AI Provider", placeHolder: "Current: " + currentProvider() },
  );
  if (!pick) return;
  await cfg.update("aiProvider", pick.value, vscode.ConfigurationTarget.Global);
  const cloud = CLOUD_PROVIDERS[pick.value];
  if (!cloud) {
    vscode.window.showInformationMessage("PyGuard: Ollama selected. Make sure Ollama is running.");
  } else if (!await context.secrets.get(cloud.secret)) {
    vscode.window.showInformationMessage(`PyGuard: ${cloud.label} selected. Set your API key to use AI.`);
  }
}
