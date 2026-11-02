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
  openai: {
    label: "OpenAI", secret: "pyguard.openaiApiKey", keyEnv: "OPENAI_API_KEY",
    modelEnv: "PYGUARD_OPENAI_MODEL", modelSetting: "openaiModel", placeHolder: "sk-... (OpenAI API Key, not a ChatGPT login)",
  },
  anthropic: {
    label: "Anthropic", secret: "pyguard.anthropicApiKey", keyEnv: "ANTHROPIC_API_KEY",
    modelEnv: "PYGUARD_ANTHROPIC_MODEL", modelSetting: "anthropicModel", placeHolder: "sk-ant-... (Anthropic API Key, not a Claude login)",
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

async function getJson(url: string, headers: Record<string, string> = {}): Promise<any> {
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

interface Model { id: string; price?: string }

// OpenRouter prices are USD per token as strings; negative means it depends on the routed model.
export function priceText(pricing: any): string | undefined {
  const input = Number(pricing?.prompt), output = Number(pricing?.completion);
  if (!Number.isFinite(input) || !Number.isFinite(output)) return undefined;
  if (input < 0 || output < 0) return "price varies";
  if (input === 0 && output === 0) return "free";
  const perM = (n: number) => "$" + Number((n * 1e6).toPrecision(3));
  return `${perM(input)} in / ${perM(output)} out per 1M tokens`;
}

// Credits spent and left on this key; undefined when OpenRouter does not answer.
async function openrouterUsage(key: string | undefined): Promise<string | undefined> {
  if (!key) return undefined;
  try {
    const { data } = await getJson("https://openrouter.ai/api/v1/key", { Authorization: `Bearer ${key}` });
    const usd = (n: number) => "$" + Number(n).toFixed(2);
    const left = data.limit == null ? "no limit" : `${usd(data.limit_remaining ?? data.limit - data.usage)} left`;
    return `Used ${usd(data.usage)}, ${left}${data.is_free_tier ? " (free tier)" : ""}`;
  } catch {
    return undefined;
  }
}

// Models the provider offers; [] when it cannot be reached, so the user types the name instead.
async function listModels(provider: string, key: string | undefined): Promise<Model[]> {
  const ids = (list: any[], field: string) => list.map((m) => ({ id: String(m[field] || "") })).filter((m) => m.id);
  try {
    if (provider === "openrouter") {
      const body = await getJson("https://openrouter.ai/api/v1/models");
      return (body.data || []).filter((m: any) => m.id).map((m: any) => ({ id: String(m.id), price: priceText(m.pricing) }))
        .sort((a: Model, b: Model) => Number(b.price === "free") - Number(a.price === "free") || a.id.localeCompare(b.id));
    }
    if (provider === "openai") {
      if (!key) return [];
      const body = await getJson("https://api.openai.com/v1/models", { Authorization: `Bearer ${key}` });
      // The list also holds embedding, audio and image models; keep the chat families
      return ids((body.data || []).filter((m: any) => /^(gpt-|o\d|chatgpt-)/.test(String(m.id))), "id")
        .filter((m) => !/(audio|realtime|transcribe|tts|image|search)/.test(m.id))
        .sort((a, b) => a.id.localeCompare(b.id));
    }
    if (provider === "anthropic") {
      if (!key) return [];
      const body = await getJson("https://api.anthropic.com/v1/models?limit=1000", { "x-api-key": key, "anthropic-version": "2023-06-01" });
      return ids(body.data || [], "id");
    }
    if (provider === "gemini") {
      if (!key) return [];
      // Key in a header, not the URL, so it stays out of logs
      const body = await getJson("https://generativelanguage.googleapis.com/v1beta/models?pageSize=1000", { "x-goog-api-key": key });
      return ids((body.models || []).filter((m: any) => (m.supportedGenerationMethods || []).includes("generateContent")), "name");
    }
    const url = vscode.workspace.getConfiguration("pyguard").get<string>("ollamaUrl") || "http://localhost:11434";
    const body = await getJson(new URL("/api/tags", url).toString());
    return ids(body.models || [], "name").map((m) => ({ ...m, price: "free, local" }));
  } catch {
    return [];
  }
}

const TYPE_NAME = "$(edit) Enter a model name...";

// Provider, then model; turns AI on, since picking a model means the user wants it.
export async function selectAiModel(context: vscode.ExtensionContext): Promise<void> {
  const provider = await selectProvider(context);
  if (!provider) return;
  const cfg = vscode.workspace.getConfiguration("pyguard");
  const cloud = CLOUD_PROVIDERS[provider];
  const label = cloud ? cloud.label : "Ollama";
  const setting = cloud ? cloud.modelSetting : "ollamaModel";
  const current = cfg.get<string>(setting) || "";
  // Gemini lists models only with a key, so ask for it before the list
  if (cloud && !await context.secrets.get(cloud.secret)) await setApiKey(context);
  const key = cloud ? await context.secrets.get(cloud.secret) : undefined;

  const [models, usage] = await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Window, title: `PyGuard: loading ${label} models` },
    () => Promise.all([listModels(provider, key), provider === "openrouter" ? openrouterUsage(key) : undefined])
  );
  // These APIs report neither prices nor usage
  const notes: Record<string, string> = {
    gemini: "prices and usage: aistudio.google.com",
    openai: "paid API; prices and usage: platform.openai.com",
    anthropic: "paid API; prices and usage: platform.claude.com",
  };
  const note = notes[provider] ?? usage;
  let model: string | undefined;
  if (models.length) {
    const pick = await vscode.window.showQuickPick(
      [{ label: TYPE_NAME, alwaysShow: true },
        ...models.map((m) => ({ label: m.id, description: [m.id === current && "current", m.price].filter(Boolean).join(" · ") || undefined }))],
      { title: `PyGuard: Select ${label} Model` + (note ? ` (${note})` : ""),
        placeHolder: `Type to filter ${models.length} models` + (provider === "openrouter" ? "; type 'free' for free ones" : ""),
        matchOnDescription: true }
    );
    if (!pick) return;
    model = pick.label === TYPE_NAME ? undefined : pick.label;
  }
  if (model === undefined) {
    model = await vscode.window.showInputBox({
      title: `PyGuard: ${label} Model`,
      prompt: models.length ? "Model name"
        : cloud ? `Could not load the ${label} model list; type a name` : "Ollama is not reachable or has no models; type a name ('ollama pull <model>' first)",
      value: current,
      ignoreFocusOut: true,
    });
  }
  if (!model?.trim()) return;
  await cfg.update(setting, model.trim(), vscode.ConfigurationTarget.Global);
  await cfg.update("aiEnabled", true, vscode.ConfigurationTarget.Global);
}

export async function selectProvider(context: vscode.ExtensionContext): Promise<string | undefined> {
  const cfg = vscode.workspace.getConfiguration("pyguard");
  const pick = await vscode.window.showQuickPick(
    [
      { label: "$(server) Ollama (Local)", description: "No API key needed.", value: "ollama" },
      { label: "$(cloud) Gemini (Cloud)", description: "Requires API key.", value: "gemini" },
      { label: "$(cloud) OpenRouter (Cloud)", description: "Requires API key.", value: "openrouter" },
      { label: "$(cloud) OpenAI: ChatGPT models (Cloud)", description: "Requires an OpenAI API key.", value: "openai" },
      { label: "$(cloud) Anthropic: Claude models (Cloud)", description: "Requires an Anthropic API key.", value: "anthropic" },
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
