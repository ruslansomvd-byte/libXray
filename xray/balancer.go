package xray

import (
	"errors"
	"fmt"

	"github.com/xtls/xray-core/features/routing"
)

// Управление балансировщиком работающего ядра без перезапуска (13.11.2026).
//
// Раньше расширение iOS переключало ноду автовыбора так: правило в конфиге,
// stopXray, runXray. Каждый такой перезапуск рвал все соединения и обнулял
// замеры наблюдателя -- на iPhone владельца 20 перезапусков за 9-13.11, из 43
// тревог 23 ложные. Xray умеет задать балансировщику выход поверх стратегии
// (routing.BalancerOverrider) -- так делает и его собственный API
// OverrideBalancerTarget. Пустая цель снимает фиксацию: дальше снова решает
// стратегия.

// BalancerState -- что балансировщик делает сейчас.
type BalancerState struct {
	// Override -- закреплённый выход, пусто -- не закреплён.
	Override string `json:"override"`
	// Principle -- кого выбрала бы сама стратегия (для leastPing -- лучшие по
	// замерам наблюдателя); пусто, пока замеров нет.
	Principle []string `json:"principle"`
}

func currentRouter() (routing.Router, error) {
	coreServerMu.Lock()
	server := coreServer
	coreServerMu.Unlock()
	if server == nil {
		return nil, errors.New("ядро не запущено")
	}
	r, ok := server.GetFeature(routing.RouterType()).(routing.Router)
	if !ok || r == nil {
		return nil, errors.New("в ядре нет маршрутизатора")
	}
	return r, nil
}

// SetBalancerOverride закрепляет за балансировщиком [balancer] выход [target];
// пустой [target] снимает закрепление.
func SetBalancerOverride(balancer, target string) error {
	if balancer == "" {
		return errors.New("не указан балансировщик")
	}
	r, err := currentRouter()
	if err != nil {
		return err
	}
	o, ok := r.(routing.BalancerOverrider)
	if !ok {
		return errors.New("маршрутизатор не умеет закреплять выход")
	}
	if err := o.SetOverrideTarget(balancer, target); err != nil {
		return fmt.Errorf("балансировщик %q: %w", balancer, err)
	}
	return nil
}

// GetBalancerState -- закрепление и выбор стратегии балансировщика [balancer].
func GetBalancerState(balancer string) (BalancerState, error) {
	var st BalancerState
	if balancer == "" {
		return st, errors.New("не указан балансировщик")
	}
	r, err := currentRouter()
	if err != nil {
		return st, err
	}
	if o, ok := r.(routing.BalancerOverrider); ok {
		st.Override, err = o.GetOverrideTarget(balancer)
		if err != nil {
			return st, fmt.Errorf("балансировщик %q: %w", balancer, err)
		}
	}
	if p, ok := r.(routing.BalancerPrincipleTarget); ok {
		// Ошибка тут -- «замеров ещё нет» или стратегия без рейтинга; это не
		// повод отказывать в ответе про закрепление.
		if tags, perr := p.GetPrincipleTarget(balancer); perr == nil {
			st.Principle = tags
		}
	}
	if st.Principle == nil {
		st.Principle = []string{}
	}
	return st, nil
}
