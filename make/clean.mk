.PHONY: clean-rust clean-flutter clean clean-cache

# 同时覆盖常规构建、项目内备用缓存及 Android 独立 Cargo 工作区。
RUST_CLEAN_TARGET_DIRS := "$(abspath $(CARGO_TARGET_DIR))" "$(ROOT)/target" \
	"$(ROOT)/.cache/cargo-target" "$(MACOS_APP_DIR)/android/rust/target"

clean-rust:
	@set -eu; \
	for target in $(RUST_CLEAN_TARGET_DIRS); do \
		case "$$target" in ""|/|"$(ROOT)"|"$(HOME)") printf '拒绝清理不安全的 Cargo 目录：%s\n' "$$target" >&2; exit 1 ;; esac; \
		[ -d "$$target" ] || continue; \
		cd "$(ROOT)" && $(CARGO) clean --target-dir "$$target"; \
	done

clean-flutter:
	cd "$(MACOS_APP_DIR)" && $(FLUTTER) clean

# 不调用 cargo/flutter clean，以保留各平台、各配置的成品及依赖解析配置。
clean-cache:
	@set -eu; \
	for target in $(RUST_CLEAN_TARGET_DIRS); do \
		case "$$target" in ""|/|"$(ROOT)"|"$(HOME)") printf '拒绝清理不安全的 Cargo 目录：%s\n' "$$target" >&2; exit 1 ;; esac; \
		[ -d "$$target" ] || continue; \
		rm -rf "$$target"/*/.fingerprint "$$target"/*/build "$$target"/*/deps "$$target"/*/incremental \
			"$$target"/*/*/.fingerprint "$$target"/*/*/build "$$target"/*/*/deps "$$target"/*/*/incremental; \
	done
	rm -rf "$(ROOT)/.cache/go-build" "$(ROOT)/.cache/go-tmp" \
		"$(MACOS_APP_DIR)/.dart_tool/flutter_build" "$(MACOS_APP_DIR)/.dart_tool/hooks_runner" \
		"$(MACOS_APP_DIR)/.dart_tool/native_assets_builder" \
		"$(MACOS_APP_DIR)/build/.cache" "$(MACOS_APP_DIR)/build/test_cache" \
		"$(MACOS_APP_DIR)/build/unit_test_assets" "$(MACOS_APP_DIR)/build/native_assets" \
		"$(MACOS_APP_DIR)/build/macos/Build/Intermediates.noindex" \
		"$(MACOS_APP_DIR)/build/macos/ModuleCache.noindex" \
		"$(MACOS_APP_DIR)/build/macos/CompilationCache.noindex" \
		"$(MACOS_APP_DIR)/build/macos/SDKStatCaches.noindex" \
		"$(MACOS_APP_DIR)/build/macos/SDKExplicitPrecompiledModules" \
		"$(MACOS_APP_DIR)/build/macos/Index.noindex" \
		"$(MACOS_APP_DIR)/android/.gradle" "$(MACOS_APP_DIR)/android/.kotlin" \
		"$(MACOS_APP_DIR)/android/.cxx" "$(MACOS_APP_DIR)/android/app/.cxx"
	@set -eu; \
	for module in "$(MACOS_APP_DIR)"/build/*; do \
		[ -d "$$module" ] && [ ! -L "$$module" ] || continue; \
		rm -rf "$$module/intermediates" "$$module/generated" "$$module/kotlin" "$$module/tmp" "$$module/.transforms"; \
	done
	@printf '%s\n' '中间缓存已清理，App、APK、Rust 成品及 dist 发布包已保留。'

clean: clean-cache
	$(MAKE) clean-rust
	$(MAKE) clean-flutter
	rm -rf "$(ROOT)/dist" "$(MACOS_APP_DIR)/android/app/src/main/rustLibs" \
		"$(MACOS_APP_DIR)/android/app/debug" "$(MACOS_APP_DIR)/android/app/profile" "$(MACOS_APP_DIR)/android/app/release" \
		"$(MACOS_RUNNER)/libcredpivot_ffi.a" "$(MACOS_RUNNER)/credpivot-native-host" \
		"$(MACOS_RUNNER)/credpivot-askpass" "$(MACOS_RUNNER)/credpivot-git-ssh" "$(MACOS_RUNNER)/credpivot-connect" \
		"$(MACOS_RUNNER)/credpivot-chrome-extension" "$(MACOS_RUNNER)/credpivot-firefox-manifest.json"
	@printf '%s\n' '缓存及编译、发布产物已清理；未清理全局依赖缓存、签名文件或已安装应用。'
