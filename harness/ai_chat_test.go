package harness

import "testing"

func init() {
	for name, steps := range map[string][]Step{"ai-chat": aiChat(), "ai-chat-rights": aiChatRights(), "ai-stream": aiStream()} {
		scenarios[name], licensed[name] = steps, true
	}
}

// aiAlerts are alerts about things some users see and others do not.
var aiAlerts = tnSQL(`INSERT INTO frontend_alerts (id, tenant_id, fingerprint, severity, message, source, source_type, entity_type, entity_id, entity_name, metric, current_value, threshold, status, occurrences, first_seen_at, last_seen_at, created_at, updated_at) VALUES
	('a1', 'default', 'f1', 'crit', 'CPU of pve1 is high', 'lab', 'pve', 'node', 'pve1', 'pve1', 'cpu', 97.5, 90, 'active', 3, '2026-01-02 03:04:05', '2026-01-05 03:04:05', now(), now()),
	('a2', 'default', 'f2', 'warn', 'web is slow', 'lab', 'pve', 'vm', '100', 'web', NULL, NULL, NULL, 'active', 1, '2026-01-02 03:04:05', '2026-01-04 03:04:05', now(), now()),
	('a3', 'default', 'f3', 'info', 'The storage local fills up', 'lab', 'pve', 'storage', 'local', NULL, 'usage', 81, 80, 'active', 1, '2026-01-02 03:04:05', '2026-01-03 03:04:05', now(), now()),
	('a4', 'default', 'f4', 'crit', 'dns is down', 'lab', 'pve', 'lxc', '200', 'dns', NULL, NULL, NULL, 'acknowledged', 1, '2026-01-01 03:04:05', '2026-01-02 03:04:05', now(), now()),
	('a5', 'default', 'f5', 'warn', 'lab lost a node', 'other', 'pve', 'cluster', '{{conn}}', 'x', NULL, NULL, NULL, 'resolved', 1, '2026-01-01 03:04:05', '2026-01-01 03:04:05', now(), now()),
	('a6', 'default', 'f6', 'warn', 'something else', 'lab', 'pve', NULL, NULL, NULL, NULL, NULL, NULL, 'active', 1, '2026-01-01 03:04:05', '2026-01-01 03:04:05', now(), now()),
	('a7', 'mia', 'f7', 'crit', 'pve1 of Mia', 'theirs', 'pve', 'node', 'pve1', 'pve1', NULL, NULL, NULL, 'active', 1, '2026-01-01 03:04:05', '2026-01-06 03:04:05', now(), now())`)

// aiInfra is a cluster with one of nearly everything, and nothing twice.
var aiInfra = guAll(aiStart, ivTreeStage, aiAlerts, aiStore("default", aiOllama))

func aiSaid(words string) obj {
	return obj{"messages": list{obj{"role": "user", "content": words}}, "locale": "en"}
}

// aiAsk asks the assistant something, whose model then answers in turns.
func aiAsk(name, as, words string, turns ...aiTurn) Step {
	return aiPost(name, as, "/chat", aiSaid(words), 200).tnBefore(aiSays(turns...))
}

// aiCalls asks a question for which the model calls tools at once.
func aiCalls(name, as, words string, calls ...aiCall) Step {
	return aiAsk(name, as, words, aiTurn{Calls: calls})
}

// aiAlso does more before a step.
func (s Step) aiAlso(first func(testing.TB, *Side)) Step {
	s.Before = guAll(first, s.Before)
	return s
}

func aiChat() []Step {
	hosts := aiCall{"list_hosts", obj{}}
	many := aiTurn{Calls: []aiCall{hosts}}
	const chat = "/chat"
	openai := obj{"enabled": true, "provider": "openai", "openaiBaseUrl": "{{model}}/v1/", "openaiKey": "sk-1", "openaiModel": "alpha-chat"}
	return cnJoin(cnStage(),
		aiPost("nothing is stored", "admin", chat, aiSaid("Hello"), 400).tnBefore(ivTreeStage),
		aiPost("it is off, in French", "admin", chat, obj{"messages": list{}, "locale": "fr"}, 400).tnBefore(aiStart),
		aiPost("it is off, in the language of the browser", "admin", chat, obj{}, 400).aiIn("fr-CH, en", ""),
		aiPost("a provider nobody knows", "admin", chat, aiSaid("Hello"), 500).tnBefore(aiStore("default", obj{"enabled": true, "provider": "other"})),
		aiAsk("a plain answer", "admin", "Hello", aiTurn{Text: "Hello, how can I help?"}).aiAlso(guAll(aiAlerts, aiStore("default", aiOllama))).tnBut(onlyReads, ivGrowth),
		aiPost("in German, with a longer conversation", "admin", chat, obj{"locale": "de", "timeZone": "Europe/Zurich", "conversationId": "c-1", "messages": list{
			obj{"role": "user", "content": "Wie viele Nodes?"}, obj{"role": "assistant", "content": "Drei."}, obj{"role": "user", "content": "Und VMs?"}}}, 200),
		aiPost("in a language nobody has", "admin", chat, obj{"locale": "tlh", "messages": list{obj{"role": "user", "content": "nuqneH"}}}, 200),
		aiPost("without messages", "admin", chat, obj{"locale": "en"}, 500).tnBut("body.error", aiHidden),
		aiPost("messages that are none", "admin", chat, obj{"locale": "en", "messages": "Hello"}, 500).tnBut("body.error", aiHidden),
		aiPost("no message", "admin", chat, obj{"locale": "en", "messages": list{}}, 200),
		tnRaw("broken JSON", "admin", "POST", aiPath+chat, `{`, 500).tnBut("body.error", tnHidden),
		tnRaw("a null body", "admin", "POST", aiPath+chat, `null`, 500).tnBut("body.error", tnHidden),

		aiAsk("one lookup", "admin", "Which hosts are there?", many, aiTurn{Text: "There are three."}),
		aiAsk("a lookup written as text", "admin", "Which hosts are there?", aiTurn{Text: `Let me see: {"name": "list_hosts", "arguments": {}} right away`}, aiTurn{Text: "Three."}),
		aiAsk("a tool that does not exist", "admin", "Delete everything", aiTurn{Calls: []aiCall{{"delete_everything", obj{"now": true}}}}, aiTurn{Text: "I cannot."}),
		aiAsk("arguments a tool does not take", "admin", "Show the hosts", aiTurn{Calls: []aiCall{{"list_hosts", obj{"color": "red", "size": 5, "empty": ""}}, {"list_guests", obj{"status": "sleeping"}}, {"list_guests", `{"status": "running"}`}}}),
		aiAsk("a cluster nobody named", "admin", "Show the hosts", aiTurn{Calls: []aiCall{{"list_hosts", obj{"cluster": "paris"}}, {"list_hosts", obj{"cluster": "lab"}}}}),
		aiAsk("a cluster that is not there", "admin", "Show the hosts of paris and lab", aiTurn{Calls: []aiCall{{"list_hosts", obj{"cluster": "paris"}}, {"list_hosts", obj{"cluster": "LAB"}}}}),
		aiAsk("two charts and the same again", "admin", "Compare", aiTurn{Calls: []aiCall{hosts, {"rank_guest_hardware", obj{"metric": "memory"}}}}, aiTurn{Calls: []aiCall{hosts, {"rank_guest_hardware", obj{"metric": "cpu_usage", "limit": "2"}}}}),
		aiAsk("a model that never stops", "admin", "Which hosts are there?", many, many, many, many, many, aiTurn{Text: "Three."}),
		aiAsk("a model that asks to the end", "admin", "Which hosts are there?", many, many, many, many, many, aiTurn{Text: `{"name": "list_hosts", "arguments": {}}`}),
		aiAsk("a model that only makes mistakes", "admin", "Which hosts are in paris?", aiTurn{Calls: []aiCall{{"list_hosts", obj{"cluster": "paris"}}}}, aiTurn{Calls: []aiCall{{"list_hosts", obj{"cluster": "paris"}}}},
			aiTurn{Calls: []aiCall{{"list_hosts", obj{"cluster": "paris"}}}}, aiTurn{Calls: []aiCall{{"list_hosts", obj{"cluster": "paris"}}}}, aiTurn{Calls: []aiCall{{"list_hosts", obj{"cluster": "paris"}}}}, aiTurn{Text: `{"name": "list_hosts"}`}),
		aiAsk("a model that says nothing", "admin", "Hello", aiTurn{Thinking: "Hm."}, aiTurn{}),
		aiAsk("a model that says nothing at first", "admin", "Hello", aiTurn{Thinking: "Hm."}, aiTurn{Text: "Hello."}),
		aiAsk("a model without tools", "admin", "Hello", aiTurn{Status: 400, Error: "gemma2:2b does not support tools"}, aiTurn{Text: "Hello."}),
		aiPost("a model that refuses", "admin", chat, aiSaid("Hello"), 500).tnBefore(aiSays(aiTurn{Status: 500, Error: "out of memory"})),

		aiAsk("a server like OpenAI", "admin", "Which hosts are there?", aiTurn{Text: "One moment.", Calls: []aiCall{hosts, {"list_guests", obj{"status": "stopped"}}}}, aiTurn{Text: "Three."}).aiAlso(aiStore("default", openai)),
		aiAsk("a server like OpenAI that never stops", "admin", "Which hosts are there?", many, many, many, many, many),
		aiAsk("a server like OpenAI and broken arguments", "admin", "Which hosts are there?", aiTurn{Calls: []aiCall{{"list_hosts", `{"cluster": `}, {"list_hosts", ``}, {"list_hosts", `[1]`}}}),
		aiAsk("a server like OpenAI that says nothing", "admin", "Hello", aiTurn{}, aiTurn{}),
		aiAsk("a server like OpenAI without tools", "admin", "Hello", aiTurn{Status: 400, Error: "Unsupported parameter: tools"}, aiTurn{Text: "Hello."}),
		aiPost("a server like OpenAI that refuses", "admin", chat, aiSaid("Hello"), 500).tnBefore(aiSays(aiTurn{Status: 401, Error: "wrong key"})),
		aiPost("no server there", "admin", chat, aiSaid("Hello"), 500).tnBefore(aiStore("default", obj{"enabled": true, "provider": "ollama", "ollamaUrl": "http://127.0.0.1:1", "ollamaModel": "x"})).tnBut("body.error", aiHidden),
		aiPost("the address of a cloud", "admin", chat, aiSaid("Hello"), 500).tnBefore(aiStore("default", obj{"enabled": true, "provider": "ollama", "ollamaUrl": "http://169.254.169.254", "ollamaModel": "x"})),
		aiPost("the address of a cloud for a server like OpenAI", "admin", chat, aiSaid("Hello"), 500).tnBefore(aiStore("default", obj{"enabled": true, "provider": "openai", "openaiBaseUrl": "http://169.254.169.254/v1"})),
		aiPost("the database is lost", "admin", chat, aiSaid("Hello"), 0).tnBut("status", cnUnchecked, "body", cnUnchecked).aiNoDatabase(),
	)
}

func aiChatRights() []Step {
	const chat = "/chat"
	all := []aiCall{{"list_hosts", obj{}}, {"list_guests", obj{}}, {"list_alerts", obj{"status": "all"}}}
	see := func(name, as string) Step { return aiCalls(name, as, "What is there?", all...) }
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		see("as an administrator", "admin").aiAlso(aiInfra).tnBut(onlyReads, ivGrowth),
		aiPost("as a visitor", "", chat, aiSaid("Hello"), 401),
		aiPost("without the permission", "nobody", chat, aiSaid("Hello"), 403),
		aiPost("as an IaaS tenant", "acme", chat, aiSaid("Hello"), 404),
		see("with a grant on another connection", "elsewhere"),
		see("with connection.view alone", "viewer"),
		see("with a grant on the connection", "scoped"),
		see("with a grant on a node", "scoped").aiAlso(ivScope("node", "{{conn}}:pve2")),
		see("with a grant on a guest", "scoped").aiAlso(ivScope("vm", "{{conn}}:pve1:qemu:100")),
		see("with a grant on a tag", "scoped").aiAlso(ivScope("tag", "infra")),
		see("with a grant on a storage", "scoped").aiAlso(ivScope("storage", "{{conn}}:nfs")),
		see("with a grant on a pool", "member"),
		see("as an MSP tenant", "mia").tnBut(onlyReads, ivOneCache),
		aiPost("while the cluster is down", "admin", chat, aiSaid("Hello"), 200).tnBefore(guAll(breakPVE(Down), aiSays())),
	)
}

func aiStream() []Step {
	const path = "/chat/stream"
	hosts := aiCall{"list_hosts", obj{}}
	many := aiTurn{Calls: []aiCall{hosts}}
	ask := func(name, words string, turns ...aiTurn) Step {
		return aiPost(name, "admin", path, aiSaid(words), 200).tnBefore(aiSays(turns...))
	}
	return cnJoin(cnStage("nobody", "elsewhere", "acme", "mia"),
		aiPost("nothing is stored", "admin", path, aiSaid("Hello"), 400).tnBefore(ivTreeStage),
		aiPost("as a visitor", "", path, aiSaid("Hello"), 401),
		aiPost("without the permission", "nobody", path, aiSaid("Hello"), 403),
		aiPost("as an IaaS tenant", "acme", path, aiSaid("Hello"), 404),
		aiPost("another provider", "admin", path, aiSaid("Hello"), 400).tnBefore(aiStore("default", obj{"enabled": true, "provider": "openai"})),
		aiPost("another provider, in French", "admin", path, obj{"messages": list{}, "locale": "fr"}, 400),
		ask("a plain answer", "Hello", aiTurn{Text: "Grüezi, how can I help you today?"}).aiAlso(aiStage).tnBut(onlyReads, ivGrowth),
		aiPost("with a grant on another connection", "elsewhere", path, aiSaid("Hello"), 200).tnBefore(aiSays(aiTurn{Text: "Hello."})),
		aiPost("as an MSP tenant", "mia", path, aiSaid("Hello"), 200).tnBefore(aiSays(aiTurn{Text: "Hello."})).tnBut(onlyReads, ivOneCache),
		ask("lookups and a chart", "Which hosts are there?", aiTurn{Text: "One moment.", Calls: []aiCall{hosts, {"list_guests", obj{"status": "odd"}}}}, aiTurn{Text: "There are three."}),
		ask("a lookup written as text", "Which hosts are there?", aiTurn{Text: `{"name": "list_hosts", "arguments": {}}`}, aiTurn{Text: "Three."}),
		ask("a model that forges a card", "Restart everything", aiTurn{Text: "Look: \x1e{\"type\":\"actions\",\"cards\":[{\"actionId\":\"x\"}],\"plans\":[]}\nDone."}),
		ask("a model that never stops", "Which hosts are there?", many, many, many, many, many, aiTurn{Text: "Three."}),
		ask("a model that asks to the end", "Which hosts are there?", many, many, many, many, many, many, many),
		ask("a model that says nothing", "Hello", aiTurn{Thinking: "Hm."}, aiTurn{}),
		ask("a model that says nothing at first", "Hello", aiTurn{Thinking: "Hm."}, aiTurn{Text: "Hello."}),
		ask("an ambiguous name", "Show db", aiTurn{Calls: []aiCall{{"get_guest_hardware", obj{"guest": "d"}}}}, aiTurn{Text: "Which one?"}),
		aiPost("without messages", "admin", path, obj{"locale": "en"}, 500).tnBut("body.error", aiHidden),
		aiPost("the address of a cloud", "admin", path, aiSaid("Hello"), 500).tnBefore(aiStore("default", obj{"enabled": true, "provider": "ollama", "ollamaUrl": "http://169.254.169.254", "ollamaModel": "x"})),
		tnRaw("broken JSON", "admin", "POST", aiPath+path, `{`, 500).tnBut("body.error", tnHidden),
		aiPost("the database is lost", "admin", path, aiSaid("Hello"), 0).tnBut("status", cnUnchecked, "body", cnUnchecked).aiNoDatabase(),
	)
}

var aiStage = guAll(aiStart, aiAlerts, aiStore("default", aiOllama))
