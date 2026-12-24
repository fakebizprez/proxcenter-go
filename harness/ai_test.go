package harness

import "testing"

func init() {
	for name, steps := range map[string][]Step{"ai-status": aiStatus(), "ai-models": aiModelLists(), "ai-test": aiProbe()} {
		scenarios[name], licensed[name] = steps, true
	}
}

func aiStatus() []Step {
	const path = aiPath + "/status"
	stored := func(settings obj) func(testing.TB, *Side) { return aiStore("default", settings) }
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "member", "acme", "mia"),
		tnGet("nothing is stored", "admin", path, 200),
		tnGet("as a visitor", "", path, 401),
		tnGet("without the permission", "nobody", path, 403),
		tnGet("on, with some actions", "admin", path, 200).tnBefore(guAll(stored(obj{"enabled": true, "provider": "ollama", "ollamaModel": "qwen3.5:9b", "ollamaUrl": "http://192.0.2.1", "openaiKey": "secret"}), aiActions("default", 3, "maintenance", "start", "made up"))),
		tnGet("with a grant on another connection", "elsewhere", path, 200),
		tnGet("with a grant on a pool", "member", path, 200),
		tnGet("as a viewer", "viewer", path, 200),
		tnGet("as an MSP tenant that inherits", "mia", path, 200),
		tnGet("as an MSP tenant with its own", "mia", path, 200).tnBefore(guAll(aiStore("mia", obj{"enabled": "true", "provider": "anthropic", "anthropicModel": "claude"}), aiActions("mia", 3))),
		tnGet("as an IaaS tenant", "acme", path, 200),
		tnGet("another provider without a model", "admin", path, 200).tnBefore(stored(obj{"enabled": true, "provider": "openai", "ollamaModel": "x", "openaiModel": 5})),
		tnGet("a provider nobody knows", "admin", path, 200).tnBefore(stored(obj{"enabled": true, "provider": "other", "ollamaModel": "x"})),
		tnGet("actions are off", "admin", path, 200).tnBefore(tnSQL(`UPDATE settings SET value = '{"enabled": false, "actions": {"start": true}}' WHERE key = 'ai_actions' AND tenant_id = 'default'`)),
		tnGet("actions nobody can read", "admin", path, 200).tnBefore(tnSQL(`UPDATE settings SET value = '"x"' WHERE key IN ('ai', 'ai_actions') AND tenant_id = 'default'`)),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

func aiModelLists() []Step {
	ask := func(name string, body obj, status int) Step { return aiPost(name, "admin", "/models", body, status) }
	ollama := obj{"provider": "ollama", "ollamaUrl": "{{model}}//"}
	openai := obj{"provider": "openai", "openaiBaseUrl": "{{model}}/v1/", "openaiKey": "sk-new"}
	saved := obj{"provider": "openai", "openaiBaseUrl": "{{model}}/v1", "openaiKey": "••••••••"}
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "acme", "mia"),
		ask("models of Ollama", ollama, 200).tnBefore(aiStart),
		aiPost("as a visitor", "", "/models", ollama, 401),
		aiPost("without the permission", "nobody", "/models", ollama, 403),
		aiPost("as a viewer", "viewer", "/models", ollama, 403),
		aiPost("with a grant on another connection", "elsewhere", "/models", ollama, 403),
		aiPost("as an IaaS tenant", "acme", "/models", ollama, 404),
		aiPost("as an MSP tenant", "mia", "/models", ollama, 200),
		ask("models of a server like OpenAI", openai, 200),
		ask("with a key that was never stored", saved, 200),
		ask("with the stored key", saved, 200).tnBefore(aiStore("default", obj{"provider": "openai", "openaiKey": "sk-stored", "openaiBaseUrl": "{{model}}/v1"})),
		aiPost("with the key of the provider", "mia", "/models", saved, 200),
		ask("with the stored key at a new address", obj{"provider": "openai", "openaiBaseUrl": "{{model}}/v1/x", "openaiKey": "••••••••"}, 0).tnBut("status", aiKeyStays, "body", aiKeyStays, "model", aiKeyStays),
		ask("nobody has models", ollama, 200).tnBefore(aiAnswers("/api/tags", obj{}, "/v1/models", obj{})),
		ask("nobody has models at a server like OpenAI", openai, 200),
		ask("the server refuses", ollama, 500).tnBefore(aiAnswers("/api/tags", PVERefusal{503, "busy"}, "/v1/models", PVERefusal{401, "wrong key"})),
		ask("a server like OpenAI refuses", openai, 500),
		ask("the server talks nonsense", ollama, 500).tnBefore(aiAnswers("/api/tags", "<html>", "/v1/models", "<html>")).tnBut("body.error", aiHidden),
		ask("models that cannot be asked", ollama, 200).tnBefore(aiAnswers("/api/tags", nil, "/api/show", PVERefusal{500, "no"})),
		ask("no server there", obj{"provider": "ollama", "ollamaUrl": "http://127.0.0.1:1"}, 500).tnBut("body.error", aiHidden),
		ask("an address that is none", obj{"provider": "ollama", "ollamaUrl": "nowhere"}, 500),
		ask("no address", obj{"provider": "ollama"}, 500),
		ask("a file as address", obj{"provider": "ollama", "ollamaUrl": "file:///etc/passwd"}, 500),
		ask("the address of a cloud", obj{"provider": "ollama", "ollamaUrl": "http://169.254.169.254/latest"}, 500),
		ask("the address of a cloud in another form", obj{"provider": "ollama", "ollamaUrl": "http://[fd00:EC2::254]/"}, 500),
		ask("the address of a cloud as a number", obj{"provider": "openai", "openaiBaseUrl": "http://2852039166/", "openaiKey": "x"}, 500),
		ask("a provider nobody knows", obj{"provider": "other"}, 500),
		ask("no provider", obj{}, 500),
		tnRaw("broken JSON", "admin", "POST", aiPath+"/models", `{`, 500).tnBut("body.error", tnHidden),
		tnRaw("a null body", "admin", "POST", aiPath+"/models", `null`, 500).tnBut("body.error", tnHidden),
		aiPost("the database is lost", "admin", "/models", ollama, 0).tnBut("status", cnUnchecked, "body", cnUnchecked).aiNoDatabase(),
	)
}

const aiKeyStays = "Node sends the stored key to whatever address the request names. Go sends it only to the address it was stored with, see docs/security-fixes.md."

func (s Step) aiNoDatabase() Step { s.NoDatabase = true; return s }

func (s Step) aiIn(language, cookie string) Step {
	s.Header = map[string]string{"Accept-Language": language}
	if cookie != "" {
		s.Header["Cookie"] = "NEXT_LOCALE=" + cookie
	}
	return s
}

func aiProbe() []Step {
	ask := func(name string, body obj, status int) Step { return aiPost(name, "admin", "/test", body, status) }
	ollama := obj{"provider": "ollama", "ollamaUrl": "{{model}}/", "ollamaModel": "qwen3.5:9b"}
	with := func(model string) obj {
		return obj{"provider": "ollama", "ollamaUrl": "{{model}}/", "ollamaModel": model}
	}
	openai := obj{"provider": "openai", "openaiBaseUrl": "{{model}}/v1/", "openaiKey": "sk-new", "openaiModel": "alpha-chat"}
	saved := obj{"provider": "openai", "openaiBaseUrl": "{{model}}/v1", "openaiKey": "••••••••", "openaiModel": "alpha-chat"}
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "acme", "mia"),
		ask("a model that fits", ollama, 200).tnBefore(guAll(aiStart, aiSays(aiTurn{Text: "I am functional."}))),
		aiPost("as a visitor", "", "/test", ollama, 401),
		aiPost("without the permission", "nobody", "/test", ollama, 403),
		aiPost("as a viewer", "viewer", "/test", ollama, 403),
		aiPost("with a grant on another connection", "elsewhere", "/test", ollama, 403),
		aiPost("as an IaaS tenant", "acme", "/test", ollama, 404),
		aiPost("as an MSP tenant", "mia", "/test", ollama, 200),
		ask("in the language of the browser", ollama, 200).aiIn("it, de-CH;q=0.8, fr;q=0.5", ""),
		ask("in Chinese", ollama, 200).aiIn("zh-Hant-TW, en", ""),
		ask("in a language nobody has", ollama, 200).aiIn("it", ""),
		ask("a model that is too large and has no tools", with("gemma2:2b"), 200),
		ask("a model that says nothing of itself", with("unlisted:1b"), 200),
		ask("without a model", obj{"provider": "ollama", "ollamaUrl": "{{model}}"}, 200),
		ask("a model that says nothing", ollama, 200).tnBefore(aiAnswers("/api/chat", obj{}, "/api/ps", PVERefusal{500, "no"})),
		ask("a slow model", ollama, 200).tnBefore(aiAnswers("/api/chat", obj{"message": obj{"content": "Yes."}, "eval_count": 5, "eval_duration": 2000000000}, "/api/ps", obj{})),
		ask("a server like OpenAI", openai, 200).tnBefore(aiAnswers("/api/chat", nil, "/api/ps", nil)),
		ask("with the stored key", saved, 200).tnBefore(aiStore("default", obj{"provider": "openai", "openaiKey": "sk-stored", "openaiBaseUrl": "{{model}}/v1"})),
		aiPost("with the key of the provider", "mia", "/test", saved, 200),
		ask("with the stored key at a new address", obj{"provider": "openai", "openaiBaseUrl": "{{model}}/other/v1", "openaiKey": "••••••••"}, 0).tnBut("status", aiKeyStays, "body", aiKeyStays, "model", aiKeyStays),
		ask("a server like OpenAI without an answer", openai, 200).tnBefore(aiAnswers("/v1/chat/completions", obj{})),
		ask("a server like OpenAI refuses", openai, 500).tnBefore(aiAnswers("/v1/chat/completions", PVERefusal{401, "The key is wrong."})),
		ask("a server like OpenAI fails", openai, 500).tnBefore(aiAnswers("/v1/chat/completions", PVERefusal{500, ""})),
		ask("the model refuses", ollama, 500).tnBefore(aiSays(aiTurn{Status: 404, Error: "model not found"})),
		ask("the server talks nonsense", ollama, 500).tnBefore(aiAnswers("/api/chat", "<html>")).tnBut("body.error", aiHidden),
		ask("no server there", obj{"provider": "ollama", "ollamaUrl": "http://127.0.0.1:1", "ollamaModel": "x"}, 500).tnBut("body.error", aiHidden),
		ask("the address of a cloud", obj{"provider": "openai", "openaiBaseUrl": "http://100.100.100.200/v1"}, 500),
		ask("a file as address", obj{"provider": "ollama", "ollamaUrl": "file:///etc/passwd"}, 500),
		ask("a provider nobody knows", obj{"provider": "other"}, 500),
		tnRaw("broken JSON", "admin", "POST", aiPath+"/test", `{`, 500).tnBut("body.error", tnHidden),
		aiPost("the database is lost", "admin", "/test", ollama, 0).tnBut("status", cnUnchecked, "body", cnUnchecked).aiNoDatabase(),
	)
}
