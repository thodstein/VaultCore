package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// abeConfig описывает COM-интерфейс Chrome Elevation Service для App-Bound Encryption (v20).
type abeConfig struct {
	CLSID string
	IIDs  []string // в порядке приоритета (новые версии интерфейса первыми)
	Slot  uint8    // индекс DecryptData в vtable (0-based)
}

// abeConfigForBrowser возвращает параметры IElevator для конкретного браузера.
// Значения синхронизированы с Chromium elevation_service_idl.idl / install_modes
// и таблицей HackBrowserData (main @ a05cbb3); для браузеров без ABE ok=false.
func abeConfigForBrowser(browserName string) (abeConfig, bool) {
	switch browserName {
	case "Google Chrome":
		return abeConfig{
			CLSID: "{708860E0-F641-4611-8895-7D867DD3675B}",
			IIDs: []string{
				"{1BF5208B-295F-4992-B5F4-3A9BB6494838}", // IElevator2Chrome
				"{463ABECF-410D-407F-8AF5-0DF35A005CC8}", // IElevatorChrome
			},
			Slot: 5,
		}, true
	case "Google Chrome Beta":
		return abeConfig{
			CLSID: "{DD2646BA-3707-4BF8-B9A7-038691A68FC2}",
			IIDs: []string{
				"{B96A14B8-D0B0-44D8-BA68-2385B2A03254}",
				"{A2721D66-376E-4D2F-9F0F-9070E9A42B5F}",
			},
			Slot: 5,
		}, true
	case "Google Chrome Dev":
		return abeConfig{
			CLSID: "{DA7FDCA5-2CAA-4637-AA17-0740584DE7DA}",
			IIDs: []string{
				"{3FEFA48E-C8BF-461F-AED6-63F658CC850A}",
				"{BB2AA26B-343A-4072-8B6F-80557B8CE571}",
			},
			Slot: 5,
		}, true
	case "Google Chrome Canary":
		return abeConfig{
			CLSID: "{704C2872-2049-435E-A469-0A534313C42B}",
			IIDs: []string{
				"{FF672E9F-0994-4322-81E5-3A5A9746140A}",
				"{4F7CE041-28E9-484F-9DD0-61A8CACEFEE4}",
			},
			Slot: 5,
		}, true
	case "Chromium":
		return abeConfig{
			CLSID: "{D133B120-6DB4-4D6B-8BFE-83BF8CA1B1B0}",
			IIDs: []string{
				"{BB19A0E5-00C6-4966-94B2-5AFEC6FED93A}",
				"{B88C45B9-8825-4629-B83E-77CC67D9CEED}",
			},
			Slot: 5,
		}, true
	case "Microsoft Edge":
		return abeConfig{
			CLSID: "{1FCBE96C-1697-43AF-9140-2897C7C69767}",
			IIDs: []string{
				"{12B23868-6DCD-4D1A-AD4C-65B0285201FC}", // IElevator3Edge (Edge 157+)
				"{8F7B6792-784D-4047-845D-1782EFBEF205}", // IElevator2
				"{C9C2B807-7731-4F34-81B7-44FF7779522B}", // IElevatorEdge
			},
			Slot: 8,
		}, true
	case "Microsoft Edge Beta":
		return abeConfig{
			CLSID: "{2D393670-D6D7-4960-92F3-96B110CD0073}",
			IIDs: []string{
				"{6D09103B-3959-4B7F-92E1-75BCC284F698}",
				"{0EEC93F9-2644-47DA-8B61-7C8CAD69DDEE}",
				"{F84A0FB0-39D9-4B57-AFA1-8D3B777749B6}",
			},
			Slot: 8,
		}, true
	case "Microsoft Edge Dev":
		return abeConfig{
			CLSID: "{4FBA23B8-B7B6-4F7C-B2EB-BF797886EE6F}",
			IIDs: []string{
				"{D937CD79-115B-4DAA-9D0F-61A57B6928EC}",
				"{D8C0EAB8-CB6B-446D-8058-25F355505456}",
				"{1592D8FD-D678-4453-B9BA-1E2B2F75532C}",
			},
			Slot: 8,
		}, true
	case "Brave":
		return abeConfig{
			CLSID: "{576B31AF-6369-4B6B-8560-E4B203A97A8B}",
			IIDs: []string{
				"{1BF5208B-295F-4992-B5F4-3A9BB6494838}",
				"{F396861E-0C8E-4C71-8256-2FAE6D759CE9}",
			},
			Slot: 5,
		}, true
	case "Brave Beta":
		return abeConfig{
			CLSID: "{2313F1CD-41F3-4347-BEC0-D722CA412C75}",
			IIDs: []string{
				"{B96A14B8-D0B0-44D8-BA68-2385B2A03254}",
				"{9EBAD7AC-6E1E-4A1C-AA85-1A70CADA8D82}",
			},
			Slot: 5,
		}, true
	case "Brave Nightly":
		return abeConfig{
			CLSID: "{1CE2F84F-70CB-4389-87DB-D0994830BB17}",
			IIDs: []string{
				"{FF672E9F-0994-4322-81E5-3A5A9746140A}",
				"{1DB2116F-71B7-49F0-8970-33B1DACFB072}",
			},
			Slot: 5,
		}, true
	default:
		return abeConfig{}, false
	}
}

// parseAppBoundEncryptedKey декодирует os_crypt.app_bound_encrypted_key: base64("APPB" || blob).
func parseAppBoundEncryptedKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("os_crypt.app_bound_encrypted_key отсутствует")
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		if d2, e2 := base64.RawStdEncoding.DecodeString(raw); e2 == nil {
			decoded = d2
		} else {
			return nil, fmt.Errorf("base64 app_bound_encrypted_key: %w", err)
		}
	}
	const prefix = "APPB"
	if len(decoded) <= len(prefix) || string(decoded[:len(prefix)]) != prefix {
		return nil, errors.New("app_bound_encrypted_key: неверный префикс (ожидался APPB)")
	}
	return decoded[len(prefix):], nil
}
