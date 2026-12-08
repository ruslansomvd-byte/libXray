// libXray is an Xray wrapper focusing on improving the experience of Xray-core mobile development.
package libXray

import (
	"encoding/json"
)

type LibXrayMethod string

const LibXrayAPIVersion = 3

const (
	LibXrayMethodGetFreePorts                LibXrayMethod = "getFreePorts"
	LibXrayMethodConvertShareLinksToXrayJson LibXrayMethod = "convertShareLinksToXrayJson"
	LibXrayMethodConvertXrayJsonToShareLinks LibXrayMethod = "convertXrayJsonToShareLinks"
	LibXrayMethodGenerateAgeKeyPair          LibXrayMethod = "generateAgeKeyPair"
	LibXrayMethodCountGeoData                LibXrayMethod = "countGeoData"
	LibXrayMethodPingBatch                   LibXrayMethod = "pingBatch"
	LibXrayMethodPingLive                    LibXrayMethod = "pingLive"
	// 17.11.2026: путь приложений (tun -> DNS -> маршрутизация), не только выход.
	LibXrayMethodTunTraffic LibXrayMethod = "tunTraffic"
	LibXrayMethodProbePath  LibXrayMethod = "probePath"
	// 17.11.2026: один HTTP-запрос мимо туннеля (журнал, когда туннель висит).
	LibXrayMethodDirectHTTP   LibXrayMethod = "directHttp"
	LibXrayMethodTestXray     LibXrayMethod = "testXray"
	LibXrayMethodRunXray      LibXrayMethod = "runXray"
	LibXrayMethodStopXray     LibXrayMethod = "stopXray"
	LibXrayMethodXrayVersion  LibXrayMethod = "xrayVersion"
	LibXrayMethodGetXrayState LibXrayMethod = "getXrayState"
	// Закрепить выход за балансировщиком / узнать его состояние без перезапуска.
	LibXrayMethodSetBalancerOverride LibXrayMethod = "setBalancerOverride"
	LibXrayMethodGetBalancerState    LibXrayMethod = "getBalancerState"

	// Движок AmneziaWG. Живёт рядом с Xray в той же библиотеке и делит с
	// ним один туннель: двух расширений туннеля мы намеренно избегаем.
	LibXrayMethodAwgStart     LibXrayMethod = "awgStart"
	LibXrayMethodAwgStop      LibXrayMethod = "awgStop"
	LibXrayMethodAwgState     LibXrayMethod = "awgState"
	LibXrayMethodAwgStats     LibXrayMethod = "awgStats"
	LibXrayMethodAwgParseConf LibXrayMethod = "awgParseConf"
	// Переоткрыть сокеты движка после смены сети (см. awg.Rebind).
	LibXrayMethodAwgRebind LibXrayMethod = "awgRebind"
	// Амнезия как socks-выход Xray (см. awg/socks.go).
	LibXrayMethodAwgSocksStart   LibXrayMethod = "awgSocksStart"
	LibXrayMethodAwgPing         LibXrayMethod = "awgPing"
	LibXrayMethodAwgSocksStopAll LibXrayMethod = "awgSocksStopAll"
	// Доля Go в памяти процесса — чтобы знать, кто ест память расширения.
	LibXrayMethodGoMemStats LibXrayMethod = "goMemStats"
	// Дополнение маршрутов для Android ниже 13 (нет excludeRoute).
	LibXrayMethodRoutesComplement LibXrayMethod = "routesComplement"
	// 22.12.2026: закрыть зависшие соединения без перезапуска ядра (upstream libXray #176).
	LibXrayMethodResetConnections LibXrayMethod = "resetConnections"
)

type LibXrayInvokeRequest struct {
	APIVersion int             `json:"apiVersion,omitempty"`
	Method     LibXrayMethod   `json:"method,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
}

type GetFreePortsRequest struct {
	Count int `json:"count,omitempty"`
}

type GetFreePortsResponse struct {
	Ports []int `json:"ports,omitempty"`
}

type AgeDecryptConfig struct {
	SecretKey string `json:"secretKey,omitempty"`
}

type ConvertShareLinksToXrayJsonRequest struct {
	Text string            `json:"text,omitempty"`
	Age  *AgeDecryptConfig `json:"age,omitempty"`
}

type AgeKeyType string

const (
	AgeKeyTypeX25519 AgeKeyType = "x25519"
	AgeKeyTypeHybrid AgeKeyType = "hybrid"
)

type GenerateAgeKeyPairRequest struct {
	KeyType AgeKeyType `json:"keyType,omitempty"`
}

type GenerateAgeKeyPairResponse struct {
	SecretKey string `json:"secretKey,omitempty"`
	PublicKey string `json:"publicKey,omitempty"`
}

type ConvertXrayJsonToShareLinksRequest struct {
	XrayJson string `json:"xrayJson,omitempty"`
}

type ConvertXrayJsonToShareLinksResponse struct {
	Links string `json:"links,omitempty"`
}

type CountGeoDataRequest struct {
	Name    string `json:"name,omitempty"`
	GeoType string `json:"geoType,omitempty"`
	DatDir  string `json:"datDir,omitempty"`
}

type PingBatchRequest struct {
	Configs     []PingBatchItemRequest `json:"configs,omitempty"`
	Timeout     int                    `json:"timeout,omitempty"`
	URL         string                 `json:"url,omitempty"`
	LocationURL string                 `json:"locationUrl,omitempty"`
	// "auto" -- привязать пробы к физическому интерфейсу (мимо туннеля, iOS),
	// имя -- к этому интерфейсу, пусто -- как раньше.
	BindInterface string `json:"bindInterface,omitempty"`
}

type PingBatchItemRequest struct {
	XrayJson    string `json:"xrayJson,omitempty"`
	OutboundTag string `json:"outboundTag,omitempty"`
}

type PingBatchResponse struct {
	Results []PingBatchItemResponse `json:"results,omitempty"`
	// Интерфейс, к которому привязаны пробы (если просили).
	Interface string `json:"interface,omitempty"`
}

type PingBatchItemResponse struct {
	Success       bool    `json:"success"`
	Delay         int64   `json:"delay"`
	Error         string  `json:"error,omitempty"`
	LocationJSON  *string `json:"locationJson,omitempty"`
	LocationError string  `json:"locationError,omitempty"`
}

// PingLiveRequest measures outbounds of the instance that is already running,
// by tag. See xray.PingLive for why this exists next to PingBatchRequest.
type PingLiveRequest struct {
	Tags    []string `json:"tags,omitempty"`
	Timeout int      `json:"timeout,omitempty"`
	URL     string   `json:"url,omitempty"`
}

type PingLiveResponse struct {
	Results []PingLiveItemResponse `json:"results,omitempty"`
}

type PingLiveItemResponse struct {
	Tag     string `json:"tag,omitempty"`
	Success bool   `json:"success"`
	Delay   int64  `json:"delay"`
	Error   string `json:"error,omitempty"`
}

type TunTrafficRequest struct {
	Tag string `json:"tag,omitempty"`
}

type TunTrafficResponse struct {
	Uplink   int64 `json:"uplink"`
	Downlink int64 `json:"downlink"`
	Counted  bool  `json:"counted"`
}

type ProbePathRequest struct {
	URL       string `json:"url,omitempty"`
	MinBytes  int64  `json:"minBytes,omitempty"`
	Timeout   int    `json:"timeout,omitempty"`
	DNSDomain string `json:"dnsDomain,omitempty"`
}

type ProbePathResponse struct {
	DNSOK         bool   `json:"dnsOk"`
	DNSMs         int64  `json:"dnsMs"`
	DNSError      string `json:"dnsError,omitempty"`
	DownloadOK    bool   `json:"downloadOk"`
	DownloadMs    int64  `json:"downloadMs"`
	DownloadBytes int64  `json:"downloadBytes"`
	DownloadError string `json:"downloadError,omitempty"`
}

type DirectHTTPRequest struct {
	Method        string            `json:"method,omitempty"`
	URL           string            `json:"url,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	BodyBase64    string            `json:"bodyBase64,omitempty"`
	ContentType   string            `json:"contentType,omitempty"`
	BindInterface string            `json:"bindInterface,omitempty"` // "auto" -- физический
	DNS           string            `json:"dns,omitempty"`           // "77.88.8.8:53"
	TimeoutSec    int               `json:"timeoutSec,omitempty"`
	MaxBody       int64             `json:"maxBody,omitempty"` // 0 -- 64 KB
}

type DirectHTTPResponse struct {
	Status     int               `json:"status"`
	BodyBase64 string            `json:"bodyBase64,omitempty"`
	Interface  string            `json:"interface,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Truncated  bool              `json:"truncated,omitempty"`
}

type RunXrayRequest struct {
	XrayJson string `json:"xrayJson,omitempty"`
}

type TestXrayRequest struct {
	XrayJson string `json:"xrayJson,omitempty"`
}

type XrayVersionResponse struct {
	Version string `json:"version,omitempty"`
}

type BalancerOverrideRequest struct {
	Balancer string `json:"balancer"`
	// Пусто -- снять закрепление.
	Target string `json:"target"`
}

type GetXrayStateResponse struct {
	Running bool `json:"running"`
}

type ResetConnectionsRequest struct {
	KeepLocalAddrs []string `json:"keepLocalAddrs,omitempty"`
}

type ResetConnectionsResponse struct {
	Closed   int `json:"closed"`
	Kept     int `json:"kept"`
	Canceled int `json:"canceled"`
}
