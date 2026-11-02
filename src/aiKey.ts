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

// Sidebar label for the current choice, e.g. "Ollama · llama3.2", or "AI off".
export function aiLabel(): string {
  const cfg = vscode.workspace.getConfiguration("pyguard");
  if (!cfg.get<boolean>("aiEnabled", false)) return "AI off";
  const provider = currentProvider();
  const cloud = CLOUD_PROVIDERS[provider];
  return `${cloud ? cloud.label : "Ollama"} · ${cfg.get<string>(cloud ? cloud.modelSetting : "ollamaModel") || "default"}`;
}

async function ollamaModels(): Promise<string[]> {
  const url = vscode.workspace.getConfiguration("pyguard").get<string>("ollamaUrl") || "http://localhost:11434";
  try {
    const res = await fetch(new URL("/api/tags", url), { signal: AbortSignal.timeout(3000) });
    const body = (await res.json()) as { models?: { name?: string }[] };
    return (body.models || []).map((m) => m.name || "").filter(Boolean);
  } catch {
    return [];  // server down: the user types the name instead
  }
}

// Provider, then model; turns AI on, since picking a model means the user wants it.
export async function selectAiModel(context: vscode.ExtensionContext): Promise<void> {
  const provider = await selectProvider(context);
  if (!provider) return;
  const cfg = vscode.workspace.getConfiguration("pyguard");
  const cloud = CLOUD_PROVIDERS[provider];
  const setting = cloud ? cloud.modelSetting : "ollamaModel";
  const current = cfg.get<string>(setting) || "";

  let model: string | undefined;
  const local = cloud ? [] : await ollamaModels();
  if (local.length) {
    model = await vscode.window.showQuickPick(local, { title: "PyGuard: Select Ollama Model", placeHolder: "Current: " + current });
  } else {
    model = await vscode.window.showInputBox({
      title: `PyGuard: ${cloud ? cloud.label : "Ollama"} Model`,
      prompt: cloud ? "Model name" : "Ollama is not reachable or has no models; type a name ('ollama pull <model>' first)",
      value: current,
      ignoreFocusOut: true,
    });
  }
  if (!model?.trim()) return;
  await cfg.update(setting, model.trim(), vscode.ConfigurationTarget.Global);
  await cfg.update("aiEnabled", true, vscode.ConfigurationTarget.Global);
  if (cloud && !await context.secrets.get(cloud.secret)) await setApiKey(context);
}

export async function selectProvider(context: vscode.ExtensionContext): Promise<string | undefined> {
  const cfg = vscode.workspace.getConfiguration("pyguard");
  const pick = await vscode.window.showQuickPick(
    [
      { label: "$(server) Ollama (Local)", description: "No API key needed.", value: "ollama" },
      { label: "$(cloud) Gemini (Cloud)", description: "Requires API key.", value: "gemini" },
      { label: "$(cloud) OpenRouter (Cloud)", description: "Requires API key.", value: "openrouter" },
    ],
    { title: "PyGuard: Select AI Provider", placeHolder: "Current: " + currentProvider() },
  );
  if (!pick) return undefined;
  await cfg.update("aiProvider", pick.value, vscode.ConfigurationTarget.Global);
  const cloud = CLOUD_PROVIDERS[pick.value];
  if (!cloud) {
    vscode.window.showInformationMessage("PyGuard: Ollama selected. Make sure Ollama is running.");
  } else if (!await context.secrets.get(cloud.secret)) {
    vscode.window.showInformationMessage(`PyGuard: ${cloud.label} selected. Set your API key to use AI.`);
  }
  return pick.value;
}
