package xray

import "testing"

func TestBalancerOverrideБезЗапущенногоЯдра(t *testing.T) {
	_ = StopXray()
	if err := SetBalancerOverride("node", "a"); err == nil {
		t.Fatal("без ядра закрепление должно отказывать")
	}
	if _, err := GetBalancerState("node"); err == nil {
		t.Fatal("без ядра состояние должно отказывать")
	}
}

func TestBalancerOverrideНаЖивомЯдре(t *testing.T) {
	config := `{
	  "log": {"loglevel": "none"},
	  "outbounds": [
	    {"protocol": "freedom", "tag": "proxy-01"},
	    {"protocol": "freedom", "tag": "proxy-02"},
	    {"protocol": "blackhole", "tag": "bypass-01"}
	  ],
	  "routing": {
	    "balancers": [{"tag": "node", "selector": ["proxy-"], "strategy": {"type": "leastPing"}, "fallbackTag": "proxy-01"}],
	    "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "node"}]
	  },
	  "observatory": {"subjectSelector": ["proxy-"], "probeUrl": "http://127.0.0.1:9/", "probeInterval": "1h", "enableConcurrency": false}
	}`
	if err := RunXray(config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })

	st, err := GetBalancerState("node")
	if err != nil {
		t.Fatal(err)
	}
	if st.Override != "" {
		t.Fatalf("до закрепления override = %q", st.Override)
	}
	if st.Principle == nil {
		t.Fatal("principle должен быть пустым списком, не nil (JSON -> [])")
	}

	// Закрепить можно и выход вне селектора (обходная нода): ядро не проверяет.
	if err := SetBalancerOverride("node", "bypass-01"); err != nil {
		t.Fatal(err)
	}
	if st, _ = GetBalancerState("node"); st.Override != "bypass-01" {
		t.Fatalf("override = %q, ждали bypass-01", st.Override)
	}

	// Снять закрепление.
	if err := SetBalancerOverride("node", ""); err != nil {
		t.Fatal(err)
	}
	if st, _ = GetBalancerState("node"); st.Override != "" {
		t.Fatalf("после снятия override = %q", st.Override)
	}

	// Несуществующий балансировщик -- внятная ошибка.
	if err := SetBalancerOverride("nope", "proxy-01"); err == nil {
		t.Fatal("неизвестный балансировщик должен отказывать")
	}
}
