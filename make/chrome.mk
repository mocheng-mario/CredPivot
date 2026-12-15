.PHONY: chrome-info chrome-host-manifest chrome-pack chrome-test firefox-unpacked firefox-pack

chrome-test:
	node --experimental-vm-modules --test tests/chrome_native_connection.test.mjs

FIREFOX_UNPACKED := $(ROOT)/dist/firefox-unpacked

## 打印扩展目录与加载方式
chrome-info:
	@echo "Chrome 扩展目录: $(CHROME_EXT_DIR)"
	@echo "在 chrome://extensions 开启开发者模式后「加载已解压的扩展程序」"
	@echo "Firefox 临时加载: make firefox-unpacked，然后在 about:debugging 加载 $(FIREFOX_UNPACKED)/manifest.json"
	@echo "Native Host 名: com.credpivot.chrome.m0"
	@echo "清单模板: $(CHROME_EXT_DIR)/native-messaging-host-m0.json"

## 复用 Release App 安装的签名副本，不能直接注册 Cargo 产物。
chrome-host-manifest:
	@set -eu; \
	APP="$(MACOS_INSTALL_DIR)/CredPivot.app"; \
	SOURCE="$$APP/Contents/Resources/credpivot-native-host"; \
	/usr/bin/codesign --verify --deep --strict "$$APP"; \
	/usr/bin/codesign --verify --strict "$$SOURCE"; \
	CERTS=$$(mktemp -d); \
	trap 'rm -f "$$CERTS"/app[0-9]* "$$CERTS"/host[0-9]*; rmdir "$$CERTS"' EXIT; \
	/usr/bin/codesign -d --extract-certificates="$$CERTS/app" "$$APP"; \
	/usr/bin/codesign -d --extract-certificates="$$CERTS/host" "$$SOURCE"; \
	cmp -s "$$CERTS/app0" "$$CERTS/host0" || { echo "请使用同一证书签名的 Release App 和 Native Host" >&2; exit 1; }; \
	DIGEST=$$(shasum -a 256 "$$SOURCE" | awk '{print $$1}'); \
	HOST="$$HOME/.credpivot/native-host/$$DIGEST/credpivot-native-host"; \
	[ -x "$$HOST" ] && cmp -s "$$SOURCE" "$$HOST" || { echo "请先启动已安装的 Release App 完成 Native Host 安装" >&2; exit 1; }; \
	DIR="$$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts"; \
	mkdir -p "$$DIR"; \
	printf '%s\n' '{' \
	  '  "name": "com.credpivot.chrome.m0",' \
	  '  "description": "CredPivot M0 Native Messaging Host",' \
	  "  \"path\": \"$$HOST\"," \
	  '  "type": "stdio",' \
	  '  "allowed_origins": ["chrome-extension://REPLACE_WITH_EXTENSION_ID/"]' \
	  '}' > "$$DIR/com.credpivot.chrome.m0.json"; \
	echo "已写入 $$DIR/com.credpivot.chrome.m0.json（请替换 allowed_origins 中的扩展 ID）"

## Chrome 打包共用文件和 Chrome 清单。Firefox 使用自己的清单。
chrome-pack:
	bash "$(ROOT)/scripts/package-release.sh" chrome "$(CHROME_EXT_DIR)"

firefox-unpacked:
	rm -rf "$(FIREFOX_UNPACKED)"
	mkdir -p "$(FIREFOX_UNPACKED)"
	cp -R "$(CHROME_EXT_DIR)/." "$(FIREFOX_UNPACKED)/"
	rm -f "$(FIREFOX_UNPACKED)/manifest.json" "$(FIREFOX_UNPACKED)/native-messaging-host-m0.json"
	cp "$(ROOT)/apps/firefox-extension/manifest.json" "$(FIREFOX_UNPACKED)/manifest.json"
	@echo "Firefox 临时加载: $(FIREFOX_UNPACKED)/manifest.json"

firefox-pack: firefox-unpacked
	bash "$(ROOT)/scripts/package-release.sh" firefox "$(FIREFOX_UNPACKED)"
