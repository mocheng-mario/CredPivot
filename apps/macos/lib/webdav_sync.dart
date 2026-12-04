import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'agent_bridge.dart';
import 'app_ui.dart';
import 'credential_confirm.dart';
import 'touch_id_gate.dart';
import 'android_webdav.dart';
import 'google_drive_setup.dart';
import 'google_drive_sync.dart';
import 'sync_scopes.dart';

/// 生命周期属于 App，而非侧边栏页面；离开同步页后仍可同步，锁定则取消网络操作。
class WebDavSync extends ChangeNotifier with WidgetsBindingObserver {
  static final instance = WebDavSync();
  static const _channel = MethodChannel('credpivot/agent');
  Map<String, dynamic> settings = {}, status = {}, preview = {};
  Map<String, dynamic> policy = defaultSyncScopes();
  Map<String, dynamic>? scopeDraft;
  String scopeSaveError = '';
  bool get scopesChanged => scopeDraft != null && !sameSyncScopes(scopeDraft!, policy);
  bool get vaultDownload => scopeEnabled(policy, 'vault', 'download');
  bool get vaultUpload => scopeEnabled(policy, 'vault', 'upload');
  bool get writesPaused => settings['writes_paused'] == true;
  bool get usesGoogleDrive => settings['provider'] == googleDriveProvider;
  bool get canUploadVault => vaultUpload && !writesPaused;
  bool get anyDownload => syncScopeNames.keys.any((kind) => scopeSupported(kind) && scopeEnabled(policy, kind, 'download'));
  bool get settingsDownload => !usesGoogleDrive && syncScopeNames.keys.any((kind) => kind != 'vault' && scopeSupported(kind) && scopeEnabled(policy, kind, 'download'));
  Map<String, dynamic>? _remote;
  bool unlocked = false, busy = false, _started = false, _attention = false;
  bool _compatibilityBlocked = false;
  bool storageUploadPaused = false;
  bool _interacting = false;
  int _epoch = 0, _failures = 0;
  DateTime _due = DateTime.now(),
      _retryAfter = DateTime.fromMillisecondsSinceEpoch(0),
      _serverRetryAfter = DateTime.fromMillisecondsSinceEpoch(0);
  Timer? _timer;
  String error = '', backupPath = '', remoteBackupPath = '';
  String cleanupNotice = '';
  String settingsNotice = '';
  String templateError = '';
  DateTime? templateUploadedAt;
  String progress = '', lastResult = '';
  String compatibilityResult = '';
  String compatibilityPendingResult = '';
  Map<String, dynamic>? errorRecord;
  Future<void> Function(String message)? onFailure;
  bool _showingFailure = false;

  String get failureMessage {
    final record = errorRecord;
    final reason = error.isEmpty ? tr('sync.errors.operation') : error;
    if (record == null) return reason;
    const types = {'login': 'login', 'totp': 'mfa', 'ssh': 'ssh', 'ssh_key': 'ssh',
      'server_login': 'server', 'recovery_codes': 'recovery', 'secure_note': 'note',
      'passkey': 'passkey', 'group': 'group', 'partition': 'partition'};
    final type = tr('sync.itemType.${types[record['kind']] ?? 'record'}');
    final title = record['title']?.toString().trim() ?? '';
    final account = record['account']?.toString().trim() ?? '';
    var identifier = [if (title.isNotEmpty) title,
      if (account.isNotEmpty && !title.contains(account)) account].join(' · ');
    if (identifier.isEmpty) {
      final id = record['id']?.toString().split(':').last ?? '';
      identifier = id.isEmpty ? tr('sync.conflict.untitled') : '#${id.length > 8 ? id.substring(0, 8) : id}';
    }
    if (record['trashed'] == true) {
      identifier = tr('sync.errors.trashedItem', args: {'identifier': identifier});
    }
    return tr('sync.errors.itemFailure', args: {'type': type, 'identifier': identifier, 'reason': reason});
  }

  bool get configured => settings['location'] is String;
  bool get connected =>
      configured &&
      status['connected'] == true &&
      status['location'] == settings['location'];
  bool get hasPreview => preview['plan_id'] is String;
  bool get needsPassword => status['password_state'] == 'awaiting_confirmation' &&
      preview['password_updated'] != true && preview['independent_password_confirmed'] != true;
  List<Map<String, dynamic>> get conflicts =>
      (preview['conflicts'] as List? ?? [])
          .map((v) => Map<String, dynamic>.from(v as Map))
          .toList();
  Map<String, String> get decisions =>
      Map<String, String>.from(preview['decisions'] as Map? ?? {});

  void start() {
    if (_started) return;
    _started = true;
    WidgetsBinding.instance.addObserver(this);
    AgentBridge.vaultChanges.addListener(_changed);
    _timer = Timer.periodic(const Duration(seconds: 5), (_) => _automatic());
  }

  void stop() {
    _timer?.cancel();
    _timer = null;
    AgentBridge.vaultChanges.removeListener(_changed);
    WidgetsBinding.instance.removeObserver(this);
    _started = false;
    setUnlocked(false);
  }

  void _changed() {
    if (busy) return;
    _due = DateTime.now().add(const Duration(seconds: 15));
    // 业务数据变化后旧预览不能继续应用，需重新生成；Agent 也会检查内容指纹。
    preview = {};
    if (unlocked) refresh().catchError((Object _) {});
    notifyListeners();
  }

  void setUnlocked(bool value) {
    if (unlocked == value) return;
    unlocked = value;
    _epoch++;
    if (!value) {
      preview = {};
      status = {};
      settings = {};
      scopeDraft = null;
      scopeSaveError = '';
      _remote = null;
      error = '';
      errorRecord = null;
      backupPath = '';
      remoteBackupPath = '';
      cleanupNotice = '';
      settingsNotice = '';
      templateError = '';
      templateUploadedAt = null;
      progress = '';
      lastResult = '';
      _resetCompatibility();
      _attention = false;
      storageUploadPaused = false;
      _invoke('webdavCancel').catchError((Object _) => <String, dynamic>{});
    } else {
      _due = DateTime.now();
      refresh().catchError((Object _) {});
    }
    // 调用者可能正在构建页面，通知放到本帧之后。
    WidgetsBinding.instance.addPostFrameCallback((_) => notifyListeners());
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && unlocked) _due = DateTime.now();
  }

  Future<Map<String, dynamic>> _invoke(String method, [Map<String, dynamic>? args]) async {
    final drive = GoogleDriveSync.instance;
    if (method == 'webdavSettings') {
      final active = await drive.activeSettings();
      if (active.isNotEmpty) return active;
    } else if (method == 'webdavCancel') {
      drive.cancel();
    } else if (usesGoogleDrive || args?['provider'] == googleDriveProvider) {
      return drive.invoke(method, settings, args);
    }
    if (Platform.isAndroid) return AndroidWebDav.instance.invoke(method, args);
    return Map<String, dynamic>.from(await _channel.invokeMethod<Map>(method, args) ?? {});
  }
  Future<Map<String, dynamic>> _native(String method, [Map<String, dynamic>? args]) => _invoke(method, args);
  Future<Map<String, dynamic>> _agent(Map<String, dynamic> args) async =>
      AgentBridge.payloadOf(await AgentBridge.request(args));
  Future<void> refresh() async {
    if (!unlocked) return;
    final epoch = _epoch;
    final nextSettings = await _native('webdavSettings');
    final nextPolicy = await loadSyncScopes(nextSettings['location']?.toString() ?? '');
    final nextStatus = await _agent({'type': 'sync_status'});
    final hostInfo = await AgentBridge.syncHostInfo();
    if (epoch != _epoch || !unlocked) return;
    if (settings['location'] != nextSettings['location']) {
      _resetCompatibility();
      templateError = '';
      templateUploadedAt = null;
      scopeDraft = null;
      scopeSaveError = '';
      _remote = null;
      preview = {};
      cleanupNotice = '';
      settingsNotice = '';
      storageUploadPaused = false;
      _serverRetryAfter = DateTime.fromMillisecondsSinceEpoch(0);
      _retryAfter = _serverRetryAfter;
    }
    if (writesPaused != (nextSettings['writes_paused'] == true)) {
      preview = {};
      _attention = false;
      lastResult = '';
    }
    settings = nextSettings;
    policy = nextPolicy;
    if (scopeDraft != null && sameSyncScopes(scopeDraft!, policy)) {
      scopeDraft = null;
      scopeSaveError = '';
    }
    if (nextStatus['pending_upload'] != true) compatibilityPendingResult = '';
    status = {...nextStatus, ...hostInfo};
    notifyListeners();
  }

  void _automatic() {
    if (!unlocked ||
        busy ||
        _showingFailure ||
        !configured ||
        !anyDownload ||
        settings['automatic'] != true ||
        _interacting ||
        DateTime.now().isBefore(_due) ||
        DateTime.now().isBefore(_retryAfter)) {
      return;
    }
    if (!vaultDownload || !connected || _attention || _compatibilityBlocked || needsPassword || hasPreview) {
      if (settingsDownload) _run(_syncSettings, vaultOperation: false);
    } else { check(); }
  }

  Future<void> _run(Future<void> Function(int epoch) action,
      {bool vaultOperation = true, bool scheduleNext = true}) async {
    if (busy || !unlocked || _showingFailure) return;
    busy = true;
    if (vaultOperation) {
      error = '';
      errorRecord = null;
      lastResult = '';
      compatibilityPendingResult = '';
    }
    progress = 'sync.progress.working';
    notifyListeners();
    final epoch = _epoch;
    var failed = false;
    String? compatibilityFailure;
    Object? compatibilityFailureLocation;
    try {
      await action(epoch);
      if (epoch == _epoch && vaultOperation) {
        _failures = 0;
        if (vaultOperation) _attention = false;
        // 清理虽不影响同步成功，但服务端限流仍约束整条连接，不能在成功收尾时清掉。
        _retryAfter = _serverRetryAfter;
      }
    } catch (e) {
      if (epoch == _epoch && unlocked) {
        failed = true;
        if (vaultOperation && _isCompatibilityFailure(e)) {
          compatibilityFailure = _operationError(e);
          compatibilityFailureLocation = settings['location'];
          compatibilityResult = compatibilityFailure;
          lastResult = '';
          _blockIncompatibleRemote();
        } else {
          _recordOperationFailure(e);
        }
        // 首次应用已提交但网络发布失败时，也要展示待发布状态并允许自动重试。
        try {
          await refresh();
        } catch (_) {}
      }
    } finally {
      if (epoch == _epoch && scheduleNext) {
        _due = DateTime.now().add(Duration(
            seconds: (settings['interval_seconds'] as num?)?.toInt() ?? 300));
      }
      busy = false;
      progress = '';
      final sameConnection = compatibilityFailure == null || compatibilityFailureLocation == settings['location'];
      final handler = failed && epoch == _epoch && unlocked && sameConnection ? onFailure : null;
      final message = handler == null ? '' : compatibilityFailure ?? failureMessage;
      _showingFailure = handler != null;
      notifyListeners();
      try {
        if (handler != null) await handler(message);
      } finally {
        _showingFailure = false;
      }
    }
  }

  void _recordOperationFailure(Object problem) {
    final details = problem is AgentException ? problem.details : null;
    final record = details?['record'];
    if (record is Map) {
      errorRecord = {for (final key in ['id', 'kind', 'title', 'account', 'trashed'])
        if (record.containsKey(key)) key: record[key]};
    }
    _failures++;
    // 限流/断网采用退避；认证和格式问题等待用户处理，避免无效轮询。
    final localChanged = problem is AgentException && problem.code == 'sync_error' &&
        ['sync.errors.localChanged', 'sync.errors.previewExpired'].contains(problem.message);
    final retryable = localChanged || (problem is PlatformException && const [
      'sync_network', 'sync.errors.network', 'sync.errors.rateLimited', 'sync.errors.server',
      'sync.errors.remoteChanged', 'sync.errors.localChanged',
    ].contains(problem.code));
    if (localChanged) preview = {};
    if (problem is PlatformException && const [
      'sync.storage.limitReached', 'sync.storage.providerFull', 'sync.storage.usageUnknown',
      'sync.storage.limitRead', 'sync.googleDrive.quota',
    ].contains(problem.code)) storageUploadPaused = true;
    _attention = !retryable;
    final serverDelay = problem is PlatformException && problem.details is Map
        ? (problem.details as Map)['retry_after'] : null;
    _retryAfter = DateTime.now().add(Duration(seconds: serverDelay is num
        ? serverDelay.toInt().clamp(60, 86400).toInt()
        : (60 * (1 << _failures.clamp(0, 6).toInt())).clamp(60, 3600).toInt()));
    _recordRateLimit(problem);
    error = _operationError(problem);
  }

  bool _isCompatibilityFailure(Object problem) {
    if (problem is AgentException) {
      return problem.isSyncSchemaMismatch ||
          (problem.code == 'sync_error' && problem.message == 'sync.errors.clientUpgrade');
    }
    return problem is PlatformException && problem.code == 'sync.errors.clientUpgrade';
  }

  void _blockIncompatibleRemote() {
    _compatibilityBlocked = true;
    preview = {};
    _remote = null;
  }

  void _resetCompatibility() {
    _compatibilityBlocked = false;
    compatibilityResult = '';
    compatibilityPendingResult = '';
  }

  String _operationError(Object error) {
    if (error is AgentException) return AgentBridge.friendlyMessage(error);
    if (error is PlatformException) {
      final message = error.message;
      if (error.code == 'sync_error' && message != null) return tr(message);
      return message ?? tr('sync.errors.network');
    }
    return tr('sync.errors.operation');
  }

  void _recordRateLimit(Object error) {
    if (error is! PlatformException ||
        error.code != 'sync.errors.rateLimited') {
      return;
    }
    final seconds =
        error.details is Map ? (error.details as Map)['retry_after'] : null;
    final until = DateTime.now().add(Duration(
        seconds:
            seconds is num ? seconds.toInt().clamp(1, 86400).toInt() : 120));
    if (until.isAfter(_serverRetryAfter)) _serverRetryAfter = until;
    if (_serverRetryAfter.isAfter(_retryAfter)) _retryAfter = _serverRetryAfter;
  }

  static const _bytesPerMiB = 1024 * 1024;
  static const _maxStorageMiB = 2147483647;

  PlatformException _storageError(String key) => PlatformException(code: key, message: tr(key));

  Future<File> _storageLimitFile(String location, int epoch) async {
    final paths = await AgentBridge.fetchAppSettings();
    final path = paths['path'];
    if (!unlocked || epoch != _epoch || settings['location'] != location ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(location) || path is! String || path.isEmpty) {
      throw _storageError('sync.storage.limitRead');
    }
    return File('${File(path).parent.path}/sync-storage-limit-$location.json');
  }

  Future<int?> _readStorageLimit(String location, int epoch) async {
    try {
      final file = await _storageLimitFile(location, epoch);
      try {
        if (await file.length() > 32) throw const FormatException();
      } on FileSystemException catch (problem) {
        if (problem.osError?.errorCode == 2) return null;
        rethrow;
      }
      final value = int.tryParse((await file.readAsString()).trim());
      if (value == null || value < 0 || value > _maxStorageMiB) throw const FormatException();
      return value == 0 ? null : value;
    } catch (_) {
      throw _storageError('sync.storage.limitRead');
    }
  }

  Future<void> _saveStorageLimit(String location, int epoch, int value) async {
    try {
      final file = await _storageLimitFile(location, epoch);
      if (value < 0 || value > _maxStorageMiB) throw const FormatException();
      final temporary = File('${file.path}.tmp');
      await temporary.writeAsString('$value', flush: true);
      if (!unlocked || epoch != _epoch || settings['location'] != location) {
        await temporary.delete();
        return;
      }
      await temporary.rename(file.path);
    } catch (_) {
      throw _storageError('sync.storage.limitWrite');
    }
  }

  Future<Map<String, dynamic>> _remoteStorage(String location, int epoch, [Map<String, String>? selected]) async {
    if (!unlocked || busy || epoch != _epoch || settings['location'] != location) {
      throw _storageError('sync.cleanup.changed');
    }
    try {
      final result = await _native('webdavStorage', {
        'location': location, 'allow_delete': connected && canUploadVault,
        if (selected != null) 'selected': selected,
      });
      if (!unlocked || epoch != _epoch || settings['location'] != location) throw _storageError('sync.cleanup.changed');
      return result;
    } catch (e) {
      _recordRateLimit(e);
      rethrow;
    }
  }

  Future<void> save(Map<String, dynamic> values) => _run((epoch) async {
        final saved = await _native('webdavSave', {...values, 'verify': values['verify'] != false});
        if (epoch != _epoch) return;
        if (settings['location'] != saved['location']) {
          _resetCompatibility();
          templateError = '';
          templateUploadedAt = null;
          _serverRetryAfter = DateTime.fromMillisecondsSinceEpoch(0);
          _retryAfter = _serverRetryAfter;
        }
        settings = saved;
        preview = {};
        _remote = null;
        await refresh();
      });

  Future<Map<String, dynamic>> testConfiguration(
      Map<String, dynamic> values) async {
    try {
      return await _native('webdavTest', values);
    } on PlatformException catch (e) {
      _recordRateLimit(e);
      final details = e.details is Map ? e.details as Map : const {};
      return {
        'ok': false,
        'cancelled': e.code == 'sync.test.cancelled',
        'checks': details['checks'] ?? [],
        'message': e.message ?? tr('sync.errors.operation'),
      };
    } catch (_) {
      return {
        'ok': false,
        'checks': [],
        'message': tr('sync.errors.operation')
      };
    }
  }

  Future<void> cancelConfigurationTest() async { await _invoke('webdavTestCancel'); }
  Future<void> _prepare(int epoch,
      {String? strategy, String remotePassword = ''}) async {
    final location = settings['location'];
    bool isCurrent() => epoch == _epoch && unlocked && settings['location'] == location;
    progress = 'sync.progress.preparing';
    notifyListeners();
    try {
      final remote = await _native('webdavRead',
          _remote?['etag'] is String ? {'etag': _remote!['etag']} : null);
      if (!isCurrent()) return;
      if (remote['not_modified'] != true) _remote = remote;
      final source = _remote;
      if (source == null || source['location'] != location) throw StateError('sync context changed');
      final result = await _agent({
        'type': 'sync_prepare',
        'location': location,
        'head': source['head'],
        'remote_ovb': source['remote_ovb'],
        if (writesPaused) 'download_only': true,
        if (strategy != null) 'strategy': strategy,
        'remote_password': remotePassword,
      });
      if (!isCurrent()) return;
      if (_compatibilityBlocked) _resetCompatibility();
      preview = result;
    } catch (_) {
      if (isCurrent()) rethrow;
    }
  }

  Future<void> prepareInitial(String strategy, String remotePassword) =>
      _run((epoch) async {
        try {
          if (canUploadVault) await _native('webdavProbe');
          if (epoch == _epoch) {
            await _prepare(epoch,
                strategy: strategy, remotePassword: remotePassword);
          }
        } finally { await _syncSettings(epoch); }
      });
  Future<void> confirmPasswordChange(String password) => _run((epoch) async {
        try {
          await _prepare(epoch, remotePassword: password);
          if (epoch == _epoch) await refresh();
        } finally { await _syncSettings(epoch); }
      });
  Future<void> check() => _run((epoch) async {
        _attention = false;
        try {
          await refresh();
          if (vaultDownload && connected && epoch == _epoch && !hasPreview) {
            if (await _resumePending(epoch) || epoch != _epoch || !unlocked) return;
            await _prepare(epoch);
            final planId = preview['plan_id'];
            if (epoch == _epoch && planId is String && conflicts.isEmpty) await _apply(epoch, planId);
          }
        } finally { await _syncSettings(epoch); }
      });

  Future<void> checkCompatibility() async {
    if (!unlocked || busy || _showingFailure || !connected || !vaultDownload || scopesChanged) return;
    final epoch = _epoch;
    final location = settings['location'] as String;
    bool isCurrent() => epoch == _epoch && unlocked && settings['location'] == location && connected && vaultDownload;
    Future<void> checkPendingWithoutRemote() async {
      final access = await _agent({
        'type': 'sync_compatibility_access',
        'location': location,
        'include_pending_upload': true,
      });
      if (isCurrent() && access['pending_upload'] == true) {
        compatibilityPendingResult = tr('sync.compatibility.pendingUnverified');
      }
    }

    busy = true;
    progress = 'sync.compatibility.checking';
    compatibilityResult = '';
    compatibilityPendingResult = '';
    notifyListeners();
    try {
      // 独立读取，避免进入会确认待发布任务或自动应用的同步流程。
      final remote = await _native('webdavRead', {'compatibility_only': true});
      if (!isCurrent()) return;
      if (remote['location'] != location) throw AgentException('sync_error', 'sync.errors.configuration');
      if (remote['empty'] == true) {
        await checkPendingWithoutRemote();
        if (!isCurrent()) return;
        compatibilityResult = tr('sync.compatibility.empty');
        return;
      }
      final result = await _agent({
        'type': 'sync_check_compatibility',
        'location': location,
        'head': remote['head'],
        'remote_ovb': remote['remote_ovb'],
      });
      if (!isCurrent()) return;
      if (_compatibilityBlocked) {
        _compatibilityBlocked = false;
        _due = DateTime.now();
      }
      compatibilityResult = tr('sync.compatibility.passed', args: {
        'local': result['local_schema_version'],
        'remote': result['remote_schema_version'],
      });
      final pendingMatchesRemote = result['pending_matches_remote'];
      if (pendingMatchesRemote is bool) {
        compatibilityPendingResult = tr(pendingMatchesRemote
            ? 'sync.compatibility.pendingMatch'
            : 'sync.compatibility.pendingDifferent');
      }
    } catch (error) {
      if (!isCurrent()) return;
      compatibilityResult = _operationError(error);
      if (_isCompatibilityFailure(error)) _blockIncompatibleRemote();
      _recordRateLimit(error);
      try {
        await checkPendingWithoutRemote();
      } catch (_) {
        // 无法读取本机待发布状态时，保留原自检错误。
      }
    } finally {
      busy = false;
      progress = '';
      notifyListeners();
    }
  }

  void updateScopes(Map<String, dynamic> selected) {
    scopeDraft = sameSyncScopes(selected, policy) ? null : selected;
    scopeSaveError = '';
    notifyListeners();
  }

  void discardScopes() {
    scopeDraft = null;
    scopeSaveError = '';
    notifyListeners();
  }

  Future<bool> saveScopes() async {
    final selected = scopeDraft;
    final location = settings['location'];
    if (!scopesChanged || selected == null || location is! String || busy || !unlocked) return false;
    var saved = false;
    scopeSaveError = '';
    await _run((epoch) async {
      await _native('webdavCancel');
      if (epoch != _epoch || !unlocked) return;
      await saveSyncScopes(location, selected);
      if (epoch != _epoch || !unlocked) return;
      policy = selected;
      scopeDraft = null;
      saved = true;
      preview = {}; _remote = null; _attention = false;
      await refresh();
    });
    if (!saved && unlocked) scopeSaveError = error;
    _due = DateTime.now();
    notifyListeners();
    return saved;
  }

  Future<void> choose(String key, String side) async {
    if (busy || !hasPreview) return;
    final updated = {...decisions, key: side};
    final offset = (preview['changes_offset'] as num?)?.toInt() ?? 0;
    await _run((epoch) async {
      final result = await _agent({
        'type': 'sync_resolve',
        'plan_id': preview['plan_id'],
        'decisions': updated
      });
      if (epoch == _epoch) {
        preview = result;
        if (offset > 0) {
          final page = await _agent({'type': 'sync_preview_page',
            'plan_id': result['plan_id'], 'offset': offset, 'limit': 20});
          if (epoch == _epoch && preview['plan_id'] == page['plan_id']) {
            preview = {...preview, ...page};
          }
        }
      }
    });
  }

  Future<void> loadPreviewPage(int offset) async {
    if (busy || !hasPreview) return;
    final planId = preview['plan_id'];
    await _run((epoch) async {
      final page = await _agent({'type': 'sync_preview_page',
        'plan_id': planId, 'offset': offset, 'limit': 20});
      if (epoch == _epoch && preview['plan_id'] == page['plan_id']) {
        preview = {...preview, ...page};
      }
    });
  }

  Future<void> interact(Future<void> Function() action) async {
    if (busy || _interacting) return;
    // 配置和身份验证窗口打开期间，不启动后台同步来抢占用户的本次操作。
    _interacting = true;
    try {
      await action();
    } finally {
      _interacting = false;
    }
  }

  Future<void> apply(String planId) => _run((epoch) async {
    try { await _apply(epoch, planId); } finally { await _syncSettings(epoch); }
  });

  Future<void> cancelPreview() => _run((epoch) async {
        await _agent({'type': 'sync_cancel'});
        if (epoch == _epoch) {
          preview = {};
        }
      });

  Future<bool> _resumePending(int epoch) async {
    final head = status['pending_head'], location = settings['location'];
    if (!canUploadVault || _compatibilityBlocked || needsPassword || status['pending_upload'] != true ||
        head is! Map || location is! String || status['location'] != location) return false;
    Map<String, dynamic>? published;
    try {
      published = await _sendPublication(epoch, location, {
        'head': head,
        'expected_head': status['known_head'],
        'resume': true,
        if (status['pending_drive_upload'] is Map) 'drive_upload': status['pending_drive_upload'],
      });
    } on AgentException catch (error) {
      if (error.code == 'sync_error' && const [
        'sync.errors.localControlChanged', 'sync.errors.localChanged',
      ].contains(error.message)) return false;
      rethrow;
    } on PlatformException catch (error) {
      if (const ['sync.errors.localControlChanged', 'sync.errors.localChanged'].contains(error.code)) return false;
      rethrow;
    }
    if (published == null) return false;
    await _completeSync(epoch, location, head, published['etag']);
    return true;
  }

  Future<Map<String, dynamic>?> _sendPublication(int epoch, String location, Map<String, dynamic> request) async {
    final limit = await _readStorageLimit(location, epoch);
    if (epoch != _epoch || !unlocked || settings['location'] != location) return null;
    progress = 'sync.progress.uploading';
    notifyListeners();
    final published = await _native('webdavPublish', {
      ...request, 'location': location,
      if (limit != null) 'storage_limit_bytes': limit * _bytesPerMiB,
    });
    if (epoch != _epoch || !unlocked || settings['location'] != location || published['published'] != true) return null;
    remoteBackupPath = published['remote_backup_path']?.toString() ?? '';
    progress = 'sync.progress.acknowledging';
    notifyListeners();
    await _agent({'type': 'sync_acknowledge', 'location': location, 'head': request['head']});
    if (epoch != _epoch || !unlocked || settings['location'] != location) return null;
    storageUploadPaused = false;
    return published;
  }

  Future<void> _apply(int epoch, String planId) async {
    final remote = _remote;
    final location = settings['location'];
    if (_compatibilityBlocked || preview['plan_id'] != planId || remote == null ||
        location is! String || remote['location'] != location) {
      throw AgentException('sync_error', 'sync.errors.previewExpired');
    }
    progress = 'sync.progress.applying';
    notifyListeners();
    final tag = remote['etag'];
    final expectedHead = remote['head'];
    dynamic cleanupHead = expectedHead, cleanupTag = tag;
    final hostInfo = await AgentBridge.syncHostInfo();
    if (epoch != _epoch || !unlocked) return;
    if (_compatibilityBlocked || preview['plan_id'] != planId || settings['location'] != location) {
      throw AgentException('sync_error', 'sync.errors.previewExpired');
    }
    final result = await _agent({'type': 'sync_apply', 'plan_id': planId,
      'host_name': hostInfo['sync_host_name'] ?? ''});
    if (epoch != _epoch || !unlocked) return;
    preview = {};
    backupPath = result['backup_path']?.toString() ?? backupPath;
    if (result['changed'] == true) AgentBridge.notifyVaultChanged();
    if (result['no_upload'] != true) {
      final published = await _sendPublication(epoch, location, {
        'etag': tag,
        'expected_head': expectedHead,
        'head': result['head'],
        'ovb': result['ovb'],
      });
      if (published == null) return;
      cleanupHead = result['head'];
      cleanupTag = published['etag'];
    }
    await _completeSync(epoch, location, cleanupHead, cleanupTag,
      upToDate: result['no_upload'] == true && result['changed'] != true,
      gitIdentityPending: result['git_identity_update_pending'] == true);
  }

  Future<void> _completeSync(int epoch, String location, dynamic cleanupHead, dynamic cleanupTag,
      {bool upToDate = false, bool gitIdentityPending = false}) async {
    _remote = null;
    if (epoch == _epoch) await refresh();
    if (epoch != _epoch || !unlocked || settings['location'] != location) return;
    if (status['pending_upload'] != true) storageUploadPaused = false;
    // 仅在远端发布/确认和状态刷新完成后展示成功；清理失败另行提示。
    lastResult = tr(writesPaused ? 'sync.status.downloadChecked' : upToDate ? 'sync.result.upToDate' : 'sync.result.completed');
    if (gitIdentityPending) {
      lastResult += '\n${tr('ssh.git.identity.updatePending')}';
    }
    notifyListeners();
    // 只有已验证并完成确认的远端版本才能作为清理依据；失败上传留到后续成功同步再处理。
    if (epoch == _epoch &&
        unlocked &&
        connected &&
        canUploadVault &&
        status['pending_upload'] == false &&
        cleanupHead is Map &&
        cleanupTag is String) {
      try {
        progress = 'sync.progress.cleanup';
        notifyListeners();
        final cleaned = await _native('webdavCleanup',
            {'location': location, 'head': cleanupHead, 'etag': cleanupTag});
        if (epoch == _epoch && cleaned['completed'] == true) cleanupNotice = '';
      } catch (e) {
        if (epoch != _epoch || !unlocked) return;
        _recordRateLimit(e);
        const reasons = {
          'sync.cleanup.deferred',
          'sync.cleanup.incomplete',
          'sync.cleanup.changed',
          'sync.cleanup.deleteUnsupported'
        };
        // 清理异常独立展示，不把已成功的同步改成失败或暂停自动同步。
        cleanupNotice =
            e is PlatformException && e.code == 'sync.errors.rateLimited'
                ? e.message ?? tr('sync.errors.rateLimited')
                : tr(e is PlatformException && reasons.contains(e.code)
                    ? e.code
                    : 'sync.cleanup.failed');
      }
    }
  }

  Future<void> _syncSettings(int epoch) async {
    if (!settingsDownload) { settingsNotice = ''; return; }
    if (configured && epoch == _epoch && unlocked) {
      try {
        progress = 'settings.sync.progress';
        notifyListeners();
        final result = await _native('webdavSyncSettings');
        if (epoch != _epoch || !unlocked) return;
        final failed = (result['failed'] as List? ?? []).map((kind) => tr(syncScopeNames[kind] ?? 'settings.sync.macos')).join('、');
        final newer = (result['local_newer'] as List? ?? []).map((kind) => tr(syncScopeNames[kind] ?? 'settings.sync.macos')).join('、');
        settingsNotice = [if (failed.isNotEmpty) tr('settings.sync.failed', args: {'files': failed}),
          if (newer.isNotEmpty) tr('sync.scope.localNewer', args: {'files': newer})].join('\n');
        AgentBridge.notifySettingsChanged();
        if (lastResult.isEmpty && failed.isEmpty) {
          lastResult = tr(writesPaused ? 'sync.status.downloadChecked' : 'sync.scope.settingsDone');
        }
      } catch (_) {
        if (epoch == _epoch && unlocked) settingsNotice = tr('settings.sync.unavailable');
      }
    }
  }

  Future<void> publishTemplate() => _run((epoch) async {
    templateError = '';
    progress = 'sync.template.upload';
    notifyListeners();
    try {
      final result = await _native('webdavPublishTemplate');
      if (epoch != _epoch || !unlocked) return;
      if (result['published'] != true) {
        templateError = tr('sync.errors.operation');
        return;
      }
      templateUploadedAt = DateTime.now();
    } catch (error) {
      if (epoch != _epoch || !unlocked) return;
      _recordRateLimit(error);
      templateError = _operationError(error);
    }
  }, vaultOperation: false, scheduleNext: false);

  Future<void> pause(bool automatic) => _run((epoch) async {
        final saved =
            await _native('webdavSave', {...settings, 'automatic': automatic});
        if (epoch == _epoch) {
          settings = saved;
          _attention = false;
          _due = DateTime.now();
        }
      });
  Future<void> disconnect() => _run((epoch) async {
        await _native('webdavRemove');
        if (epoch == _epoch) {
          settings = {};
          status = {};
          preview = {};
          _remote = null;
          _resetCompatibility();
          backupPath = '';
          remoteBackupPath = '';
          cleanupNotice = '';
          settingsNotice = '';
          templateError = '';
          templateUploadedAt = null;
          lastResult = '';
        }
      });
}

class _RemoteStorageDialog extends StatefulWidget {
  const _RemoteStorageDialog({required this.sync, required this.location, required this.epoch, required this.formatTime});

  final WebDavSync sync;
  final String location;
  final int epoch;
  final String Function(dynamic) formatTime;

  @override
  State<_RemoteStorageDialog> createState() => _RemoteStorageDialogState();
}

class _RemoteStorageDialogState extends State<_RemoteStorageDialog> {
  final _selected = <String>{};
  List<Map<String, dynamic>> _files = [];
  bool _busy = true, _loaded = false, _unverified = false, _verifyDelete = false;
  String _notice = '', _error = '';

  bool get _valid => widget.sync.unlocked && widget.sync._epoch == widget.epoch &&
      widget.sync.settings['location'] == widget.location;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() { _busy = true; _error = ''; });
    try {
      final result = await widget.sync._remoteStorage(widget.location, widget.epoch);
      final files = (result['files'] as List).map((row) => Map<String, dynamic>.from(row as Map)).toList();
      files.sort((first, second) {
        final suggested = (second['suggested'] == true ? 1 : 0).compareTo(first['suggested'] == true ? 1 : 0);
        if (suggested != 0) return suggested;
        final time = ((second['time_ms'] as num?) ?? 0).compareTo((first['time_ms'] as num?) ?? 0);
        return time == 0 ? (first['name'] as String).compareTo(second['name'] as String) : time;
      });
      if (!mounted || !_valid) return;
      setState(() {
        _files = files;
        _loaded = true;
        _unverified = result['unverified'] == true;
        _verifyDelete = result['verify_delete'] == true;
        _selected.clear();
      });
    } catch (e) {
      if (mounted && _valid) setState(() {
        _files = [];
        _loaded = false;
        _selected.clear();
        _error = widget.sync._operationError(e);
      });
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _delete() async {
    final items = <String, String>{
      for (final row in _files)
        if (row['deletable'] == true && _selected.contains(row['id']))
          row['id'] as String: row['token'] as String,
    };
    if (items.isEmpty) return;
    setState(() { _busy = true; _notice = ''; _error = ''; });
    try {
      ModalRoute<bool>? confirmationRoute;
      final confirmed = await showDialog<bool>(context: context, builder: (dialog) {
        confirmationRoute ??= ModalRoute.of<bool>(dialog);
        return AlertDialog(
          title: const LText('sync.storage.deleteTitle'),
          content: LText(widget.sync.usesGoogleDrive ? 'sync.storage.confirmDrive' : 'sync.storage.confirmDav',
              args: {'count': items.length}),
          actions: [
            TextButton(onPressed: () => Navigator.pop(dialog, false), child: const LText('common.cancel')),
            FilledButton(onPressed: () => Navigator.pop(dialog, true), child: const LText('common.delete')),
          ],
        );
      });
      await confirmationRoute?.completed;
      if (confirmed != true || !mounted || !_valid ||
          !await requireTouchId(context, reason: 'sync.storage.deleteTitle', confirmed: true)) return;
      if (!mounted || !_valid) return;
      try {
        final result = await widget.sync._remoteStorage(widget.location, widget.epoch, items);
        if (mounted && _valid) {
          _notice = [
            if ((result['deleted'] as num? ?? 0) > 0) tr('sync.storage.deleted', args: {'count': result['deleted']}),
            if ((result['retiring'] as num? ?? 0) > 0) tr('sync.storage.retiring', args: {'count': result['retiring']}),
          ].join('\n');
        }
      } catch (e) {
        if (mounted && _valid) _notice = tr('sync.storage.deleteFailed', args: {'reason': widget.sync._operationError(e)});
      }
      if (mounted && _valid) await _load();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  String _formatBytes(num? bytes) {
    if (bytes == null) return tr('sync.storage.sizeUnknown');
    if (bytes < 1024) return '${bytes.toInt()} B';
    if (bytes < WebDavSync._bytesPerMiB) return '${(bytes / 1024).toStringAsFixed(1)} KiB';
    return '${(bytes / WebDavSync._bytesPerMiB).toStringAsFixed(1)} MiB';
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.sync,
    builder: (context, _) {
      final valid = _valid;
      final total = _files.fold<num>(0, (sum, row) => sum + (row['bytes'] as num? ?? 0));
      final suggested = _files.where((row) => row['suggested'] == true).map((row) => row['id'] as String).toSet();
      if (suggested.isEmpty) {
        final oldest = _files.lastIndexWhere((row) =>
            row['deletable'] == true && row['role'] == 'history' && row['time_ms'] is num);
        if (oldest >= 0) suggested.add(_files[oldest]['id'] as String);
      }
      return PopScope(
        canPop: !_busy || !valid,
        child: AlertDialog(
          title: const LText('sync.storage.manage'),
          content: SizedBox(
            width: 610,
            height: MediaQuery.sizeOf(context).height * .55,
            child: !valid ? const LText('sync.cleanup.changed') : Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (_busy) const LinearProgressIndicator(),
                if (_loaded) Padding(
                  padding: const EdgeInsets.symmetric(vertical: 8),
                  child: LText(_files.any((row) => row['bytes'] == null) ? 'sync.storage.partialTotal' : 'sync.storage.total',
                      args: {'size': _formatBytes(total)}),
                ),
                if (_notice.isNotEmpty) AppNotice(_notice),
                if (_error.isNotEmpty) AppNotice(_error),
                if (_unverified) AppNotice(tr('sync.storage.unverified')),
                if (_verifyDelete) Padding(
                  padding: const EdgeInsets.symmetric(vertical: 8),
                  child: const LText('sync.storage.verifyDelete'),
                ),
                if (_loaded && _files.isEmpty) const LText('sync.storage.empty'),
                Expanded(child: ListView.builder(
                  itemCount: _files.length,
                  itemBuilder: (context, index) {
                    final row = _files[index], removable = _files[index]['deletable'] == true;
                    final role = tr('sync.storage.role.${row['role']}');
                    final status = tr(suggested.contains(row['id']) ? 'sync.storage.suggested'
                        : removable ? 'sync.storage.deletable' : 'sync.storage.kept');
                    return CheckboxListTile(
                      controlAffinity: ListTileControlAffinity.leading,
                      value: _selected.contains(row['id']),
                      onChanged: removable && !_busy ? (checked) => setState(() {
                        final id = row['id'] as String;
                        if (checked == true) { _selected.add(id); } else { _selected.remove(id); }
                      }) : null,
                      title: Text(role, style: Theme.of(context).textTheme.titleSmall),
                      subtitle: Text('${row['name']}\n${widget.formatTime(row['time_ms'])}  ·  ${_formatBytes(row['bytes'] as num?)}  ·  $status'),
                      isThreeLine: true,
                    );
                  },
                )),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: _busy && valid ? null : () => Navigator.pop(context), child: const LText('common.close')),
            TextButton(onPressed: _busy || !valid ? null : _load, child: const LText('common.refresh')),
            TextButton(onPressed: _busy || !valid || suggested.isEmpty ? null : () {
              setState(() => _selected.addAll(suggested));
            }, child: const LText('sync.storage.selectSuggested')),
            FilledButton(onPressed: _busy || !valid || _selected.isEmpty ? null : _delete, child: const LText('common.delete')),
          ],
        ),
      );
    },
  );
}

class WebDavSyncPage extends StatelessWidget {
  const WebDavSyncPage({super.key});
  WebDavSync get sync => WebDavSync.instance;
  bool get _uploadingTemplate =>
      sync.busy && sync.progress == 'sync.template.upload';

  static Future<Map<String, dynamic>?> configurationDraft(BuildContext context, {bool bootstrap = false, Map<String, dynamic>? initialSettings}) async {
    final sync = WebDavSync.instance;
    final current = initialSettings ?? (bootstrap ? <String, dynamic>{} : sync.settings);
    final stored = current['provider'] == googleDriveProvider ? <String, dynamic>{} : current;
    var chosenPolicy = !bootstrap && sync.configured && !sync.usesGoogleDrive
      ? Map<String, dynamic>.from(sync.policy)
      : null;
    Future<bool> chooseWebDavPolicy(BuildContext context) async {
      chosenPolicy ??= stored['sync_policy'] is Map
          ? await chooseSyncScopes(context, Map<String, dynamic>.from(stored['sync_policy'] as Map), requireVaultDownload: bootstrap)
          : await chooseSavedSyncScopes(context, location: stored['location']?.toString() ?? '', requireVaultDownload: bootstrap);
      return chosenPolicy != null;
    }
    final server = TextEditingController(
        text: stored['server_url']?.toString() ?? '');
    final existing = Uri.tryParse(server.text);
    final port = TextEditingController(
        text: stored['port']?.toString() ?? (existing?.hasPort == true ? existing!.port.toString() : ''));
    final directory = TextEditingController(
        text: stored['directory']?.toString() ?? 'CredPivot');
    final username = TextEditingController(
        text: stored['username']?.toString() ?? '');
    final password = TextEditingController(text: bootstrap ? stored['password']?.toString() ?? '' : '');
    final dailyHistoryCount = TextEditingController(
        text: ((stored['daily_history_count'] as num?)?.toInt() ?? 5).toString());
    final driveAvailable = GoogleDriveSync.available;
    final services = ['webdav', if (Platform.isMacOS || driveAvailable) googleDriveProvider];
    const webDavDocs = {
      'custom': 'https://datatracker.ietf.org/doc/html/rfc4918',
      'nutstore': 'https://help.jianguoyun.com/?p=2064',
      'nextcloud': 'https://docs.nextcloud.com/server/latest/user_manual/en/files/access_webdav.html',
      'owncloud': 'https://doc.owncloud.com/server/11.1/classic_ui/files/access_webdav.html',
    };
    const nutstoreAddress = 'https://dav.jianguoyun.com/dav/';
    var service = driveAvailable && current['provider'] == googleDriveProvider ? googleDriveProvider : 'webdav';
    var provider = current['provider']?.toString() ?? 'custom';
    if (!webDavDocs.containsKey(provider)) provider = 'custom';
    var filledNutstoreAddress = false;
    bool selectedGoogleDrive() => service == googleDriveProvider;
    bool supportsAddressTemplate() => provider == 'nextcloud' || provider == 'owncloud';
    bool switchBlocked() =>
        !bootstrap && sync.configured && (selectedGoogleDrive() != sync.usesGoogleDrive);
    Future<void> showWebDavDocs(BuildContext context, String selected) async {
      final url = webDavDocs[selected]!;
      var openFailed = false;
      await showDialog<void>(context: context, builder: (_) => StatefulBuilder(
        builder: (dialog, update) => AlertDialog(
          title: LText('sync.docs.title', args: {'provider': tr('sync.providers.$selected')}),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              LText('sync.docs.$selected'),
              if (openFailed) ...[
                const SizedBox(height: 12),
                const LText('sync.docs.openFailed'),
                SelectableText(url),
              ],
            ],
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(dialog), child: const LText('common.close')),
            TextButton(
              onPressed: () async {
                var opened = false;
                try {
                  opened = await WebDavSync._channel.invokeMethod<bool>('openHttpsUrl', url) == true;
                } on PlatformException {
                  // 保留提示，方便手动打开链接。
                } on MissingPluginException {
                  // 旧版宿主不支持打开链接时，仍可复制地址。
                }
                if (dialog.mounted) update(() => openFailed = !opened);
              },
              child: const LText('sync.docs.open'),
            ),
          ],
        ),
      ));
    }
    var interval = (stored['interval_seconds'] as num?)?.toInt() ?? 300;
    final intervals = {60, 300, 900, 1800, 3600, interval}.toList()..sort();
    var automatic = stored['automatic'] != false;
    final initial = [
      server.text,
      port.text,
      directory.text,
      username.text,
      service,
      provider,
      interval,
      automatic,
      dailyHistoryCount.text
    ];
    final form = GlobalKey<FormState>();
    var testing = false;
    var confirmingSave = false;
    var testStarted = false, cancelRequested = false;
    Map<String, dynamic>? testReport;
    void clearTest() {
      testReport = null;
    }
    Map<String, dynamic> draftValues() => {
          'sync_policy': chosenPolicy,
          'provider': provider,
          'server_url': server.text.trim(),
          'port': port.text.trim(),
          'directory': directory.text,
          'username': username.text.trim(),
          'password': password.text,
          'automatic': automatic,
          'interval_seconds': interval,
          'daily_history_count': int.tryParse(dailyHistoryCount.text.trim()),
        };
    String? addressError(String? value) {
      try {
        final text = value?.trim() ?? '';
        final uri = Uri.tryParse(text);
        if (uri == null ||
            uri.scheme.toLowerCase() != 'https' ||
            uri.host.isEmpty ||
            uri.userInfo.isNotEmpty ||
            uri.hasQuery ||
            uri.hasFragment ||
            RegExp(r'[\x00-\x20\x7f\\]').hasMatch(text) ||
            uri.pathSegments.any((s) => s == '.' || s == '..')) {
          return tr('sync.errors.address');
        }
        if (uri.hasPort && (uri.port < 1 || uri.port > 65535)) {
          return tr('sync.errors.port');
        }
        return null;
      } on FormatException {
        return tr('sync.errors.address');
      }
    }

    String? portError(String? value) {
      final text = value?.trim() ?? '';
      if (text.isEmpty) return null;
      final number = int.tryParse(text);
      if (number == null || number < 1 || number > 65535) {
        return tr('sync.errors.port');
      }
      try {
        final uri = Uri.tryParse(server.text.trim());
        if (uri?.hasPort == true && uri!.port != number) {
          return tr('sync.errors.portConflict');
        }
      } on FormatException {
        return tr('sync.errors.address');
      }
      return null;
    }

    String? directoryError(String? value) {
      final text = value ?? '';
      if (utf8.encode(text).length > 2048 ||
          RegExp(r'[\x00-\x1f\x7f\\]').hasMatch(text) ||
          text.split('/').any((s) => s == '.' || s == '..')) {
        return tr('sync.errors.directoryPath');
      }
      return null;
    }

    String? usernameError(String? value) {
      final raw = value ?? '';
      final name = raw.trim();
      return name.isEmpty || utf8.encode(name).length > 1024 ||
          raw.contains(':') || RegExp(r'[\x00-\x1f\x7f]').hasMatch(raw)
          ? tr('sync.errors.username')
          : null;
    }

    String? suggestedWebDavAddress() {
      if (!supportsAddressTemplate() || addressError(server.text) != null ||
          usernameError(username.text) != null) return null;
      final name = username.text.trim();
      if (name == '.' || name == '..' || name.contains('/') || name.contains('\\')) return null;
      final uri = Uri.parse(server.text.trim());
      final segments = uri.pathSegments.toList();
      if (segments.any((part) => ['remote.php', 'public.php', 'dav', 'webdav'].contains(part.toLowerCase()))) {
        return null;
      }
      while (segments.isNotEmpty && segments.last.isEmpty) {
        segments.removeLast();
      }
      return uri.replace(pathSegments: [...segments, 'remote.php', 'dav', 'files', name, '']).toString();
    }

    String previewUrl() {
      if (addressError(server.text) != null ||
          portError(port.text) != null ||
          directoryError(directory.text) != null) {
        return '';
      }
      final uri = Uri.parse(server.text.trim());
      final segments = uri.pathSegments.toList();
      if (segments.isNotEmpty && segments.last.isEmpty) {
        segments.removeLast();
      }
      segments.addAll(directory.text.split('/').where((s) => s.isNotEmpty));
      segments.add('');
      var resolved = uri.replace(
          port: port.text.trim().isEmpty ? null : int.parse(port.text.trim()),
          pathSegments: segments);
      if (resolved.path.isEmpty) {
        resolved = resolved.replace(path: '/');
      }
      return resolved.toString();
    }

    Map<String, dynamic>? values;
    try {
      values = await showDraftDialog<Map<String, dynamic>>(
          context: context,
          isBusy: () => testing || confirmingSave,
          hasChanges: () =>
              password.text.isNotEmpty ||
              [
                server.text,
                port.text,
                directory.text,
                username.text,
                service,
                provider,
                interval,
                automatic,
                dailyHistoryCount.text
              ]
                  .asMap()
                  .entries
                  .any((entry) => entry.value != initial[entry.key]),
          builder: (ctx) => StatefulBuilder(
              builder: (ctx, setLocal) => AppEditDialog(
                    title: LText(bootstrap ? 'sync.bootstrap.configure' : 'sync.configure.title'),
                    content: SizedBox(
                        width: appEditDialogWidth(ctx),
                        child: AbsorbPointer(
                            absorbing: testing || confirmingSave,
                            child: SingleChildScrollView(
                                child: Form(
                                    key: form,
                                    child: Column(
                                        mainAxisSize: MainAxisSize.min,
                                        crossAxisAlignment:
                                            CrossAxisAlignment.stretch,
                                        children: [
                                          AppFieldRow(label: tr('sync.configure.service'),
                                            child: DropdownButtonFormField<String>(
                                              initialValue: service,
                                              isExpanded: true,
                                              decoration: InputDecoration(),
                                              items: services
                                                  .map((v) => DropdownMenuItem(
                                                      value: v,
                                                      enabled: v != googleDriveProvider || driveAvailable,
                                                      child: LText(v == googleDriveProvider
                                                          ? driveAvailable ? 'sync.providers.googleDrive' : 'sync.googleDrive.unavailableOption'
                                                          : 'sync.providers.webdav',
                                                          style: v == googleDriveProvider && !driveAvailable
                                                            ? TextStyle(color: Theme.of(ctx).disabledColor) : null)))
                                                  .toList(),
                                              onChanged: (value) {
                                                if (value == null || value == service) return;
                                                setLocal(() {
                                                  service = value;
                                                  clearTest();
                                                });
                                              })),
                                          const SizedBox(height: 18),
                                          if (Platform.isMacOS && !driveAvailable)
                                            const AppNotice('sync.googleDrive.buildConfig'),
                                          if (switchBlocked())
                                            AppNotice(tr('sync.configure.disconnectToSwitch'))
                                          else if (selectedGoogleDrive())
                                            const LText('sync.googleDrive.permission')
                                          else ...[
                                            AppFieldRow(label: tr('sync.configure.provider'),
                                              help: tr('sync.docs.title', args: {'provider': tr('sync.providers.$provider')}),
                                              onHelpPressed: () => showWebDavDocs(ctx, provider),
                                              child: DropdownButtonFormField<String>(
                                                initialValue: provider,
                                                isExpanded: true,
                                                decoration: InputDecoration(),
                                                items: webDavDocs.keys.map((value) => DropdownMenuItem(
                                                  value: value,
                                                  child: LText('sync.providers.$value'),
                                                )).toList(),
                                                onChanged: (value) {
                                                  if (value == null || value == provider) return;
                                                  setLocal(() {
                                                    provider = value;
                                                    clearTest();
                                                    if (filledNutstoreAddress && provider != 'nutstore') {
                                                      server.clear();
                                                      filledNutstoreAddress = false;
                                                    }
                                                    if (provider == 'nutstore' && server.text.trim().isEmpty) {
                                                      server.text = nutstoreAddress;
                                                      filledNutstoreAddress = true;
                                                    }
                                                  });
                                                },
                                              )),
                                            const SizedBox(height: 18),
                                            const LText('sync.configure.help'),
                                            const SizedBox(height: 12),
                                            LText(provider == 'nutstore'
                                                ? 'sync.configure.policyNutstore'
                                                : 'sync.configure.policyStandard'),
                                            const SizedBox(height: 18),
                                            AppFieldRow(label: tr(
                                                        'sync.configure.server'), help: tr(supportsAddressTemplate()
                                                        ? 'sync.configure.serverTemplateHelp'
                                                        : 'sync.configure.serverHelp'), child: TextFormField(
                                                controller: server,
                                                autocorrect: false,
                                                enableSuggestions: false,
                                                validator: addressError,
                                                onChanged: (_) => setLocal(() {
                                                  filledNutstoreAddress = false;
                                                  clearTest();
                                                }),
                                                decoration: InputDecoration(errorMaxLines: 3))),
                                            const SizedBox(height: 18),
                                            AppFieldRow(label: tr(
                                                        'sync.configure.port'), help: tr(
                                                        'sync.configure.portHelp'), child: TextFormField(
                                                controller: port,
                                                keyboardType:
                                                    TextInputType.number,
                                                validator: portError,
                                                onChanged: (_) =>
                                                    setLocal(clearTest),
                                                decoration: InputDecoration(errorMaxLines: 3))),
                                            const SizedBox(height: 18),
                                            AppFieldRow(label: tr(
                                                        'sync.configure.directory'), help: tr(
                                                        'sync.configure.directoryHelp'), child: TextFormField(
                                                controller: directory,
                                                autocorrect: false,
                                                enableSuggestions: false,
                                                validator: directoryError,
                                                onChanged: (_) =>
                                                    setLocal(clearTest),
                                                decoration: InputDecoration(errorMaxLines: 3))),
                                            if (previewUrl().isNotEmpty) ...[
                                              const SizedBox(height: 12),
                                              const LText(
                                                  'sync.configure.resolvedUrl'),
                                              const SizedBox(height: 6),
                                              SelectableText(previewUrl()),
                                            ],
                                            const SizedBox(height: 18),
                                            AppFieldRow(label: tr(
                                                        'sync.configure.username'), child: TextFormField(
                                                controller: username,
                                                onChanged: (_) =>
                                                    setLocal(clearTest),
                                                autocorrect: false,
                                                enableSuggestions: false,
                                                validator: usernameError,
                                                decoration: InputDecoration(errorMaxLines: 3))),
                                            if (suggestedWebDavAddress() case final String address)
                                              Align(
                                                alignment: Alignment.centerRight,
                                                child: TextButton(
                                                  onPressed: () => setLocal(() {
                                                    server.text = address;
                                                    filledNutstoreAddress = false;
                                                    clearTest();
                                                  }),
                                                  child: const LText('sync.configure.fillWebDavAddress'),
                                                ),
                                              ),
                                            const SizedBox(height: 18),
                                            AppFieldRow(label: tr(
                                                        'sync.configure.password'), help: tr(
                                                        'sync.configure.passwordHelp'), child: TextFormField(
                                                controller: password,
                                                onChanged: (_) =>
                                                    setLocal(clearTest),
                                                obscureText: true,
                                                autocorrect: false,
                                                enableSuggestions: false,
                                                validator: (v) => (v == null ||
                                                            v.isEmpty) &&
                                                        (stored['password_saved'] !=
                                                                true ||
                                                            previewUrl() !=
                                                                stored[
                                                                    'root'] ||
                                                            username.text
                                                                    .trim() !=
                                                                stored[
                                                                    'username'])
                                                    ? tr(
                                                        'sync.errors.passwordMissing')
                                                    : null,
                                                decoration: InputDecoration(errorMaxLines: 3))),
                                            const SizedBox(height: 18),
                                            AppFieldRow(label: tr(
                                                        'sync.configure.interval'), child: DropdownButtonFormField<int>(isExpanded: true,
                                                initialValue: interval,
                                                decoration: InputDecoration(),
                                                items: intervals
                                                    .map((v) => DropdownMenuItem(
                                                        value: v,
                                                        child: v % 60 == 0
                                                            ? LText(
                                                                'sync.configure.minutes',
                                                                args: {
                                                                    'minutes':
                                                                        v ~/ 60
                                                                  })
                                                            : LText(
                                                                'sync.configure.seconds',
                                                                args: {
                                                                    'seconds': v
                                                                  })))
                                                    .toList(),
                                                onChanged: (value) {
                                                  if (value != null) {
                                                    setLocal(() {
                                                      clearTest();
                                                      interval = value;
                                                    });
                                                  }
                                                })),
                                            const SizedBox(height: 18),
                                            AppFieldRow(label: tr('sync.configure.dailyHistoryCount'), help: tr('sync.configure.dailyHistoryHelp'), child: TextFormField(
                                                controller: dailyHistoryCount,
                                                keyboardType: TextInputType.number,
                                                inputFormatters: [
                                                  FilteringTextInputFormatter.digitsOnly,
                                                ],
                                                decoration: InputDecoration(),
                                                validator: (value) {
                                                  final count = int.tryParse(value?.trim() ?? '');
                                                  return count == null || count < 3 || count > 99
                                                      ? tr('sync.errors.dailyHistoryCount') : null;
                                                },
                                                onChanged: (_) => setLocal(clearTest))),
                                            AppFieldRow(label: tr('sync.configure.automatic'),
                                              child: Align(alignment: Alignment.centerLeft, child: Switch(
                                                value: automatic,
                                                onChanged: (value) =>
                                                    setLocal(() {
                                                      clearTest();
                                                      automatic = value;
                                                    })))),
                                            const SizedBox(height: 16),
                                            LText(bootstrap ? 'sync.bootstrap.connectionHelp' : 'sync.test.help'),
                                            if (testing) ...[
                                              const SizedBox(height: 12),
                                              const LinearProgressIndicator(),
                                              const SizedBox(height: 8),
                                              const LText('sync.test.running'),
                                            ],
                                            if (testReport != null) ...[
                                              const SizedBox(height: 14),
                                              Text(
                                                  tr(testReport!['cancelled'] ==
                                                          true
                                                      ? 'sync.test.cancelled'
                                                      : testReport!['ok'] ==
                                                              true
                                                          ? 'sync.test.success'
                                                          : 'sync.test.failed'),
                                                  style: const TextStyle(
                                                      fontWeight:
                                                          FontWeight.w600)),
                                              for (final check
                                                  in (testReport!['checks']
                                                          as List? ??
                                                      []))
                                                Padding(
                                                    padding:
                                                        const EdgeInsets.only(
                                                            top: 10),
                                                    child: Row(
                                                        crossAxisAlignment:
                                                            CrossAxisAlignment
                                                                .start,
                                                        children: [
                                                          Icon(
                                                              check['passed'] ==
                                                                      true
                                                                  ? Icons
                                                                      .check_circle_outline
                                                                  : check['failed'] == true
                                                                      ? Icons.error_outline
                                                                      : Icons.info_outline,
                                                              size: 18,
                                                              color: check[
                                                                          'passed'] ==
                                                                      true
                                                                  ? Theme.of(
                                                                          ctx)
                                                                      .colorScheme
                                                                      .primary
                                                                  : check['failed'] == true
                                                                      ? Theme.of(ctx).colorScheme.error
                                                                      : Theme.of(ctx).colorScheme.tertiary),
                                                          const SizedBox(
                                                              width: 8),
                                                          Expanded(
                                                              child: Text([
                                                            tr('sync.probe.${check['key']}'),
                                                            if ((check['statuses']
                                                                        as List? ??
                                                                    [])
                                                                .isNotEmpty)
                                                              'HTTP ${(check['statuses'] as List).join(', ')}',
                                                            if (check['passed'] !=
                                                                    true &&
                                                                check['skipped'] !=
                                                                    true && check['failed'] != true)
                                                              tr('sync.test.fallback'),
                                                          ].join(' · '))),
                                                        ])),
                                              if (testReport!['ok'] ==
                                                  true) ...[
                                                const SizedBox(height: 12),
                                                LText('sync.test.initialMode',
                                                    args: {
                                                      'mode': tr(
                                                          'sync.test.mode.${testReport!['initial_creation']}')
                                                    }),
                                              ],
                                              if (testReport!['message']
                                                  is String) ...[
                                                const SizedBox(height: 12),
                                                AppNotice(testReport!['message']
                                                    as String),
                                              ],
                                            ],
                                          ],
                                        ]))))),
                    actions: [
                      TextButton(
                          onPressed: cancelRequested || confirmingSave
                              ? null
                              : () async {
                                  if (testing) {
                                    setLocal(() => cancelRequested = true);
                                    if (testStarted) {
                                      await sync.cancelConfigurationTest();
                                    }
                                    return;
                                  }
                                  Navigator.pop(ctx);
                                },
                          child: LText(
                              testing ? 'sync.test.stop' : 'common.cancel')),
                      if (!bootstrap && !selectedGoogleDrive() && !switchBlocked()) OutlinedButton.icon(
                          onPressed: testing || confirmingSave
                              ? null
                              : () async {
                                  if (form.currentState?.validate() != true) {
                                    return;
                                  }
                                  setLocal(() {
                                    testing = true;
                                    cancelRequested = false;
                                    testReport = null;
                                  });
                                  Map<String, dynamic>? draft;
                                  try {
                                    if (!await chooseWebDavPolicy(ctx) || !ctx.mounted || cancelRequested) return;
                                    draft = draftValues();
                                    if (!await requireTouchId(ctx,
                                        reason: 'sync.auth.test')) {
                                      return;
                                    }
                                    if (!ctx.mounted || !sync.unlocked) return;
                                    if (cancelRequested) {
                                      setLocal(() => testReport = {
                                            'ok': false,
                                            'cancelled': true,
                                            'checks': []
                                          });
                                      return;
                                    }
                                    testStarted = true;
                                    final report =
                                        await sync.testConfiguration(draft);
                                    if (ctx.mounted) {
                                      setLocal(() => testReport = report);
                                    }
                                  } finally {
                                    if (draft != null) draft['password'] = '';
                                    testStarted = false;
                                    if (ctx.mounted) {
                                      setLocal(() {
                                        testing = false;
                                        cancelRequested = false;
                                      });
                                    }
                                  }
                                },
                          icon: const Icon(Icons.network_check, size: 18),
                          label: const LText('sync.test.action')),
                      if (selectedGoogleDrive() && !switchBlocked())
                        FilledButton(
                          onPressed: confirmingSave ? null : () async {
                            setLocal(() => confirmingSave = true);
                            try {
                              final drive = await googleDriveConfiguration(ctx, current, bootstrap: bootstrap);
                              if (drive != null && ctx.mounted && (bootstrap || sync.unlocked)) {
                                Navigator.pop(ctx, drive);
                              }
                            } finally {
                              if (ctx.mounted) setLocal(() => confirmingSave = false);
                            }
                          },
                          child: const LText('common.continue'),
                        )
                      else if (!switchBlocked()) FilledButton(
                          onPressed: testing || confirmingSave
                              ? null
                              : () async {
                                  if (confirmingSave || form.currentState?.validate() != true) return;
                                  setLocal(() => confirmingSave = true);
                                  try {
                                    if (!await chooseWebDavPolicy(ctx) || !ctx.mounted) return;
                                    // 确认和身份验证完成前保留表单；取消时继续编辑当前草稿。
                                    if (!bootstrap && !await requireTouchId(ctx, reason: 'sync.auth.configure')) return;
                                    if (!ctx.mounted || (!bootstrap && !sync.unlocked)) return;
                                    Navigator.pop(ctx, {...draftValues(), 'verify': testReport?['ok'] != true});
                                  } finally {
                                    if (ctx.mounted) setLocal(() => confirmingSave = false);
                                  }
                                },
                          child: LText(bootstrap ? 'common.continue' : testReport?['ok'] == true ? 'common.save' : 'sync.configure.save')),
                    ],
                  )));
    } finally {
      server.dispose();
      port.dispose();
      directory.dispose();
      username.dispose();
      password.dispose();
      dailyHistoryCount.dispose();
    }
    return values;
  }

  Future<void> _configure(BuildContext context) async {
    final values = await configurationDraft(context);
    if (values == null) {
      await sync.refresh().catchError((Object _) {});
      return;
    }
    try {
      if (context.mounted) await sync.save(values);
    } finally { values['password'] = ''; values.remove('drive_connection'); }
  }

  Future<void> _initial(BuildContext context) async {
    String? strategy;
    final password = TextEditingController();
    Map<String, String>? values;
    try {
      values = await showDraftDialog<Map<String, String>>(
          context: context,
          hasChanges: () => strategy != null || password.text.isNotEmpty,
          builder: (ctx) => StatefulBuilder(
              builder: (ctx, setLocal) => AppEditDialog(
                    title: const LText('sync.initial.title'),
                    content: SizedBox(
                        width: appEditDialogWidth(ctx),
                        child: SingleChildScrollView(
                            child: Column(
                                mainAxisSize: MainAxisSize.min,
                                crossAxisAlignment: CrossAxisAlignment.stretch,
                                children: [
                              const LText('sync.initial.help'),
                              const SizedBox(height: 18),
                              RadioGroup<String>(
                                  groupValue: strategy,
                                  onChanged: (value) =>
                                      setLocal(() => strategy = value),
                                  child: Column(children: [
                                    for (final value in (sync.canUploadVault ? ['remote', 'local', 'merge'] : ['merge'])) ...[
                                      RadioListTile<String>(
                                          value: value,
                                          contentPadding: EdgeInsets.zero,
                                          title: LText('sync.strategy.$value'),
                                          subtitle: LText(
                                              'sync.strategy.${value}Help')),
                                      const SizedBox(height: 8)
                                    ],
                                  ])),
                              const SizedBox(height: 12),
                              AppFieldRow(label: tr('sync.initial.remotePassword'), help: tr(
                                          'sync.initial.remotePasswordHelp'), child: TextField(
                                  controller: password,
                                  obscureText: true,
                                  autocorrect: false,
                                  enableSuggestions: false,
                                  decoration: InputDecoration())),
                            ]))),
                    actions: [
                      TextButton(
                          onPressed: () => Navigator.pop(ctx),
                          child: const LText('common.cancel')),
                      FilledButton(
                          onPressed: strategy == null
                              ? null
                              : () => Navigator.pop(ctx, {
                                    'strategy': strategy!,
                                    'password': password.text
                                  }),
                          child: const LText('sync.initial.preview'))
                    ],
                  )));
    } finally {
      password.dispose();
    }
    if (values == null || !context.mounted) return;
    try {
      await sync.prepareInitial(values['strategy']!, values['password']!);
      _showSyncResult(context);
    } finally {
      values['password'] = '';
    }
  }

  Future<void> _apply(BuildContext context) async {
    final planId = sync.preview['plan_id'];
    if (planId is! String) return;
    if (await requireTouchId(context, reason: 'sync.auth.apply') && context.mounted) {
      await sync.apply(planId);
      _showSyncResult(context);
    }
  }

  Future<void> _confirmPasswordChange(BuildContext context) async {
    final password = TextEditingController();
    String? value;
    try {
      value = await showDraftDialog<String>(
          context: context,
          hasChanges: () => password.text.isNotEmpty,
          builder: (ctx) => AppEditDialog(
                title: const LText('sync.password.confirmTitle'),
                content: SizedBox(
                    width: appEditDialogWidth(ctx),
                    child: SingleChildScrollView(
                        child: Column(mainAxisSize: MainAxisSize.min,
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                      LText(sync.status['password_remote_independent'] == true
                          ? 'sync.password.independentConfirmHelp'
                          : sync.status['password_conflict'] == true
                          ? 'sync.password.conflictHelp'
                          : 'sync.password.confirmHelp'),
                      const SizedBox(height: 16),
                      TextField(controller: password, obscureText: true,
                          autofocus: true, autocorrect: false,
                          enableSuggestions: false,
                          decoration: InputDecoration(hintText: tr('sync.password.newPassword'))),
                    ]))),
                actions: [
                  TextButton(onPressed: () => Navigator.pop(ctx),
                      child: const LText('common.cancel')),
                  FilledButton(onPressed: () {
                    if (password.text.isNotEmpty) Navigator.pop(ctx, password.text);
                  }, child: const LText('sync.password.verify')),
                ],
              ));
    } finally {
      password.dispose();
    }
    if (value == null || !context.mounted || !sync.unlocked) return;
    try {
      await sync.confirmPasswordChange(value);
      _showSyncResult(context);
    } finally {
      value = null;
    }
  }

  Future<void> _check(BuildContext context) async {
    await sync.check();
    _showSyncResult(context);
  }

  void _showSyncResult(BuildContext context) {
    if (!context.mounted || !sync.unlocked) return;
    // 失败由 App 根页面统一弹窗，避免手动操作再重复弹出或排队显示底部提示。
    if (sync.error.isNotEmpty) return;
    final message = sync.hasPreview
            ? tr('sync.result.needsReview')
            : sync.lastResult;
    if (message.isEmpty) return;
    // 确认按钮位于预览底部；浮动提示避免结果只出现在屏幕上方而被忽略。
    final messenger = ScaffoldMessenger.of(context);
    messenger.hideCurrentSnackBar();
    messenger.showSnackBar(SnackBar(
        content: Text(message), duration: const Duration(seconds: 6)));
  }

  Future<void> _disconnect(BuildContext context) async {
    if (await requireTouchId(context, reason: 'sync.auth.disconnect')) {
      await sync.disconnect();
    }
  }

  Future<void> _toggle(BuildContext context) async {
    if (await requireTouchId(context, reason: 'sync.auth.configure')) {
      await sync.pause(sync.settings['automatic'] != true);
    }
  }

  Future<void> _editStorageLimit(BuildContext context) async {
    final location = sync.settings['location'], epoch = sync._epoch;
    if (location is! String) return;
    int? current;
    var loadError = '';
    try {
      current = await sync._readStorageLimit(location, epoch);
    } catch (e) {
      loadError = sync._operationError(e);
    }
    if (!context.mounted || !sync.unlocked || epoch != sync._epoch) return;
    final form = GlobalKey<FormState>();
    var draft = current?.toString() ?? '';
    final value = await showDialog<int>(context: context, builder: (dialog) => AlertDialog(
      title: const LText('sync.storage.limit'),
      content: SizedBox(width: 420, child: Form(key: form, child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (loadError.isNotEmpty) AppNotice(loadError),
          const LText('sync.storage.limitHelp'),
          const SizedBox(height: 12),
          TextFormField(
            initialValue: draft,
            keyboardType: TextInputType.number,
            decoration: const InputDecoration(suffixText: 'MiB'),
            onChanged: (value) => draft = value,
            validator: (value) {
              final text = value?.trim() ?? '';
              final parsed = int.tryParse(text);
              if (text.isEmpty || (RegExp(r'^\d+$').hasMatch(text) && parsed != null &&
                  parsed <= WebDavSync._maxStorageMiB)) return null;
              return tr('sync.storage.limitInvalid');
            },
          ),
        ],
      ))),
      actions: [
        TextButton(onPressed: () => Navigator.pop(dialog), child: const LText('common.cancel')),
        FilledButton(onPressed: () {
          if (form.currentState?.validate() == true) Navigator.pop(dialog, int.tryParse(draft.trim()) ?? 0);
        }, child: const LText('common.save')),
      ],
    ));
    if (value == null || !context.mounted || !sync.unlocked || epoch != sync._epoch) return;
    try {
      await sync._saveStorageLimit(location, epoch, value);
    } catch (e) {
      if (context.mounted && sync.unlocked && epoch == sync._epoch) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(sync._operationError(e))));
      }
    }
  }

  Future<void> _manageRemoteStorage(BuildContext context) async {
    final location = sync.settings['location'];
    if (location is! String) return;
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _RemoteStorageDialog(sync: sync, location: location, epoch: sync._epoch, formatTime: _time),
    );
  }

  String _time(dynamic value) {
    if (value is! num || value <= 0) return tr('sync.time.unknown');
    final date = DateTime.fromMillisecondsSinceEpoch(value.toInt()).toLocal();
    String two(int n) => n.toString().padLeft(2, '0');
    return '${date.year}-${two(date.month)}-${two(date.day)} ${two(date.hour)}:${two(date.minute)}:${two(date.second)} ${date.timeZoneName}';
  }

  String _field(String value) {
    if (value == 'deletion') return tr('sync.fields.deletion');
    final table = value.split('.').first, field = value.split('.').last;
    if (['secret', 'active_password_revision', 'password_active_since_ms']
        .contains(field)) {
      return tr('sync.fields.password');
    }
    if (field == 'username') return tr('sync.fields.username');
    if (['origin', 'uris', 'pending_mfa_uris'].contains(field)) return tr('sync.fields.websites');
    if (field == 'notes') return tr('sync.fields.notes');
    if (field == 'custom_fields') return tr('sync.fields.customFields');
    if (field == 'related_item_ids') return tr('sync.fields.relatedRecords');
    if (['tags', 'favorite', 'category'].contains(field)) return tr('sync.fields.organization');
    if (['history_limit', 'reminder_days', 'mfa_state', 'ssh_sign_policy'].contains(field)) return tr('sync.fields.policy');
    if (['linked_mfa_ids', 'otp_extra_parameters'].contains(field)) return tr('sync.fields.mfa');
    if (field == 'linked_login_id') return tr('sync.fields.loginLink');
    if (field == 'partition_id') return tr('partitions.label');
    if (field == 'linked_ssh_key_id') return tr('sync.fields.ssh');
    if (field == 'details_json') return tr('sync.fields.details');
    if (field == 'title' || field == 'name' || field == 'label') {
      return tr('sync.fields.title');
    }
    if (field == 'group_id' || table == 'credential_groups') {
      return tr('sync.fields.group');
    }
    if (field == 'trashed' || field == 'trashed_at_ms') {
      return tr('sync.fields.trash');
    }
    if (table == 'totp_credentials' || field == 'linked_totp_id') {
      return tr('sync.fields.mfa');
    }
    if (table == 'password_candidates' || table == 'password_history') {
      return tr('sync.fields.history');
    }
    if (table.startsWith('recovery_code')) {
      return tr('sync.fields.recoveryCodes');
    }
    if (table == 'ssh_keys') return tr('sync.fields.ssh');
    if (table == 'passkey_credentials') return tr('sync.fields.passkey');
    if (table == 'server_login_profiles') return tr('sync.fields.server');
    return tr('sync.fields.other');
  }

  Widget _side(
      Map<String, dynamic> conflict, String side, BuildContext context) {
    final info = Map<String, dynamic>.from(conflict[side] as Map);
    final selected = sync.decisions[conflict['key']] == side;
    return Expanded(
        child: Material(
            color: selected
                ? AppColors.primary.withValues(alpha: .08)
                : AppColors.background,
            borderRadius: BorderRadius.circular(12),
            child: InkWell(
                borderRadius: BorderRadius.circular(12),
                onTap: sync.busy
                    ? null
                    : () => sync.choose(conflict['key'] as String, side),
                child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(children: [
                            Icon(
                                selected
                                    ? Icons.radio_button_checked
                                    : Icons.radio_button_off,
                                size: 18,
                                color: selected
                                    ? AppColors.primary
                                    : AppColors.muted),
                            const SizedBox(width: 8),
                            Expanded(child: LText('sync.side.$side'))
                          ]),
                          const SizedBox(height: 12),
                          if (info['deleted'] == true)
                            const LText('sync.conflict.deleted')
                          else
                            Text(
                                info['title']?.toString() ??
                                    tr('sync.conflict.untitled'),
                                style: const TextStyle(
                                    fontWeight: FontWeight.w600)),
                          const SizedBox(height: 8),
                          if ((info['partition_name']?.toString() ?? '').isNotEmpty)
                            Text('${tr('partitions.label')}：${info['partition_name']}'),
                          LText('sync.conflict.created',
                              args: {'time': _time(info['created_at_ms'])}),
                          const SizedBox(height: 6),
                          LText('sync.conflict.modified',
                              args: {'time': _time(info['updated_at_ms'])}),
                        ])))));
  }

  Widget _conflict(Map<String, dynamic> conflict, BuildContext context) {
    final local = conflict['local'] as Map, remote = conflict['remote'] as Map;
    final lt = local['updated_at_ms'], rt = remote['updated_at_ms'];
    final seconds =
        lt is num && rt is num ? ((lt - rt).abs() / 1000).round() : null;
    return Container(
        margin: const EdgeInsets.only(top: 16),
        padding: const EdgeInsets.all(16),
        decoration: BoxDecoration(
            border: Border.all(color: AppColors.border),
            borderRadius: BorderRadius.circular(14)),
        child:
            Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Text(
              (local['title'] ??
                      remote['title'] ??
                      tr('sync.conflict.untitled'))
                  .toString(),
              style: const TextStyle(fontWeight: FontWeight.w600)),
          const SizedBox(height: 8),
          LText('sync.conflict.fields', args: {
            'fields': (conflict['changed_fields'] as List)
                .map((v) => _field(v.toString()))
                .toSet()
                .join('、')
          }),
          const SizedBox(height: 8),
          if (seconds != null)
            LText('sync.conflict.timeDifference', args: {
              'days': seconds ~/ 86400,
              'hours': seconds % 86400 ~/ 3600,
              'minutes': seconds % 3600 ~/ 60,
              'seconds': seconds % 60
            }),
          const SizedBox(height: 14),
          Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
            _side(conflict, 'local', context),
            const SizedBox(width: 12),
            _side(conflict, 'remote', context)
          ]),
        ]));
  }

  Widget _diffSide(BuildContext context, Map? metadata, {String? action}) {
    if (metadata == null) return const LText('sync.diff.pending');
    final color = action == 'deleted'
        ? Theme.of(context).colorScheme.error
        : action == 'added'
            ? AppColors.green
            : AppColors.primary;
    return SizedBox(
      width: 220,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (action != null) ...[
            LText('sync.diff.action.$action', style: TextStyle(color: color, fontWeight: FontWeight.w600)),
            const SizedBox(height: 6),
          ],
          if (metadata['deleted'] == true)
            const LText('sync.diff.absent')
          else ...[
            Text(metadata['title']?.toString() ?? tr('sync.conflict.untitled'),
                maxLines: 2, overflow: TextOverflow.ellipsis),
            for (final field in ['partition_name', 'username', 'website'])
              if ((metadata[field]?.toString() ?? '').isNotEmpty)
                Tooltip(message: metadata[field].toString(),
                    child: Text(metadata[field].toString(), maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 12, color: AppColors.muted))),
            if (metadata['trashed'] == true) const LText('sync.diff.trashed'),
            Text(_time(metadata['updated_at_ms']),
                style: TextStyle(fontSize: 11, color: AppColors.muted)),
          ],
        ],
      ),
    );
  }

  Widget _diffTable(BuildContext context) {
    if (!sync.preview.containsKey('changes')) {
      return AppNotice(tr('sync.diff.unavailable'));
    }
    final rows = (sync.preview['changes'] as List? ?? [])
        .map((value) => Map<String, dynamic>.from(value as Map)).toList();
    if (rows.isEmpty) return AppNotice(tr('sync.diff.noChanges'));
    final start = (sync.preview['changes_offset'] as num?)?.toInt() ?? 0;
    final total = (sync.preview['changes_total'] as num?)?.toInt() ?? rows.length;
    final end = start + rows.length;
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        const LText('sync.diff.help'),
        const SizedBox(height: 12),
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: DataTable(
            columnSpacing: 20,
            horizontalMargin: 12,
            dataRowMinHeight: 130,
            dataRowMaxHeight: 180,
            columns: const [
              DataColumn(label: LText('sync.diff.record')),
              DataColumn(label: LText('sync.diff.local')),
              DataColumn(label: LText('sync.diff.remote')),
              DataColumn(label: LText('sync.diff.result')),
            ],
            rows: rows.map((change) {
              final local = change['local'] as Map;
              final remote = change['remote'] as Map;
              final fields = (change['changed_fields'] as List? ?? [])
                  .map((field) => _field(field.toString())).toSet().join('、');
              return DataRow(key: ValueKey(change['key']), cells: [
                DataCell(SizedBox(width: 190, child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text((local['title'] ?? remote['title'] ?? tr('sync.conflict.untitled')).toString(),
                        maxLines: 2, overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontWeight: FontWeight.w600)),
                    if (fields.isNotEmpty) ...[
                      const SizedBox(height: 8),
                      Text(fields, maxLines: 3, overflow: TextOverflow.ellipsis,
                          style: TextStyle(fontSize: 12, color: AppColors.muted)),
                    ],
                    if (change['conflict'] == true) ...[
                      const SizedBox(height: 8),
                      LText(change['pending'] == true ? 'sync.diff.conflict' : 'sync.diff.resolved',
                          style: TextStyle(color: AppColors.primary)),
                    ],
                  ],
                ))),
                DataCell(_diffSide(context, local, action: change['local_action'] as String)),
                DataCell(_diffSide(context, remote, action: change['remote_action'] as String)),
                DataCell(_diffSide(context, change['result'] as Map?)),
              ]);
            }).toList(),
          ),
        ),
        const SizedBox(height: 12),
        Wrap(spacing: 12, runSpacing: 8, crossAxisAlignment: WrapCrossAlignment.center, children: [
          LText('sync.diff.range', args: {'start': start + 1, 'end': end, 'total': total}),
          TextButton(onPressed: sync.busy || start == 0 ? null : () => sync.loadPreviewPage((start - 20).clamp(0, total).toInt()),
              child: const LText('sync.diff.previous')),
          TextButton(onPressed: sync.busy || end >= total ? null : () => sync.loadPreviewPage(end),
              child: const LText('sync.diff.next')),
        ]),
      ]);
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
      listenable: sync,
      builder: (context, _) => ListView(
              padding: const EdgeInsets.fromLTRB(24, 6, 24, 24),
              children: [
                AppPanel(
                    title: tr(sync.usesGoogleDrive ? 'sync.providers.googleDrive' : 'sync.title'),
                    subtitle: tr('sync.description'),
                    icon: Icons.cloud_sync_outlined,
                    trailing: FilledButton.icon(
                        onPressed: !sync.unlocked || sync.busy || sync.scopesChanged || (sync.hasPreview && !sync.settingsDownload) || (sync.configured && !sync.anyDownload)
                            ? null
                            : () => sync.interact(() => !sync.configured
                                ? _configure(context)
                                : sync.vaultDownload && sync.needsPassword
                                    ? _confirmPasswordChange(context)
                                    : !sync.vaultDownload || sync.connected
                                    ? _check(context)
                                    : _initial(context)),
                        icon: const Icon(Icons.sync, size: 18),
                        label: LText(sync.vaultDownload && sync.needsPassword
                            ? 'sync.password.verify'
                            : sync.configured
                            ? sync.storageUploadPaused && sync.connected ? 'sync.storage.retry' : 'sync.actions.now'
                            : 'sync.actions.configure')),
                    child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          if (sync.busy && !_uploadingTemplate) ...[
                            const LinearProgressIndicator(),
                            const SizedBox(height: 8),
                            LText(sync.progress.isEmpty
                                ? 'sync.progress.working'
                                : sync.progress),
                            const SizedBox(height: 16)
                          ],
                          if (sync.error.isNotEmpty) ...[
                            AppNotice(sync.failureMessage),
                            const SizedBox(height: 16)
                          ],
                          if (sync.compatibilityResult.isNotEmpty) ...[
                            AppNotice([
                              sync.compatibilityResult,
                              if (sync.compatibilityPendingResult.isNotEmpty)
                                sync.compatibilityPendingResult,
                            ].join('\n')),
                            const SizedBox(height: 16),
                          ],
                          if (sync.cleanupNotice.isNotEmpty) ...[
                            AppNotice(sync.cleanupNotice),
                            const SizedBox(height: 16)
                          ],
                          if (sync.settingsNotice.isNotEmpty) ...[
                            AppNotice(sync.settingsNotice),
                            const SizedBox(height: 16)
                          ],
                          if (sync.lastResult.isNotEmpty) ...[
                            Row(children: [
                              Icon(Icons.check_circle_outline,
                                  size: 18, color: AppColors.green),
                              const SizedBox(width: 8),
                              Expanded(child: Text(sync.lastResult)),
                            ]),
                            const SizedBox(height: 16)
                          ],
                          LText(sync.configured && !sync.vaultDownload ? 'sync.scope.settingsOnly' : sync.connected
                              ? (sync.settings['automatic'] == true
                                  ? 'sync.status.automatic'
                                  : 'sync.status.paused')
                              : 'sync.status.notConnected'),
                          if (sync.writesPaused) ...[
                            const SizedBox(height: 12),
                            AppNotice(tr(sync.settings['write_pause_reason'] == 'sync.errors.probeJournal'
                                ? 'sync.status.writeJournalUnavailable' : 'sync.status.writesPaused')),
                            Align(alignment: Alignment.centerLeft, child: OutlinedButton(
                              onPressed: !sync.unlocked || sync.busy ? null : () => sync.interact(() => _configure(context)),
                              child: const LText('sync.actions.retestWrites'),
                            )),
                          ],
                          if (sync.hasPreview) ...[
                            const SizedBox(height: 10),
                            const LText('sync.status.previewPending')
                          ],
                          if (sync.unlocked) ...[
                            const SizedBox(height: 10),
                            LText('sync.host.local', args: {'name': sync.status['sync_host_name'] ?? ''}),
                          ],
                          if (sync.connected && sync.status['control_revision'] != null) ...[
                            const SizedBox(height: 10),
                            LText('sync.password.version', args: {'version': sync.status['control_revision']}),
                          ],
                          if (sync.connected && sync.status['password_state'] == 'pending_publish') ...[
                            const SizedBox(height: 12),
                            AppNotice(tr('sync.password.pendingPublish')),
                          ],
                          if (sync.needsPassword) ...[
                            const SizedBox(height: 12),
                            AppNotice(tr(sync.status['password_conflict'] == true
                                ? 'sync.password.conflictHelp' : 'sync.password.confirmHelp')),
                            const SizedBox(height: 8),
                            LText('sync.password.remoteVersion', args: {
                              'version': sync.status['password_remote_revision'] ?? '',
                              'host': (sync.status['password_remote_host']?.toString() ?? '').isEmpty
                                  ? tr('sync.host.unknown') : sync.status['password_remote_host'],
                            }),
                          ],
                          if (sync.configured) ...[
                            const SizedBox(height: 16),
                            if (!sync.anyDownload) const LText('sync.scope.none'),
                            if (!sync.writesPaused && sync.status['local_changes_retained'] == true) const LText('sync.scope.retained'),
                            const SizedBox(height: 10),
                            if (!sync.connected && sync.vaultDownload) ...[
                              const SizedBox(height: 10),
                              const LText('sync.status.joinHelp')
                            ],
                            const SizedBox(height: 12),
                            LText('sync.status.lastSuccess', args: {
                              'time': _time(sync.status['last_synced_ms'])
                            }),
                            if (sync.connected && sync.status['generation'] != null) ...[
                              const SizedBox(height: 8),
                              LText('sync.host.remote', args: {'name':
                                (sync.status['remote_host_name']?.toString() ?? '').isEmpty
                                  ? tr('sync.host.unknown') : sync.status['remote_host_name']}),
                            ],
                            if (sync.status['pending_upload'] == true ||
                                (sync.writesPaused && sync.status['local_changes_retained'] == true)) ...[
                              const SizedBox(height: 8),
                              LText(sync.writesPaused ? 'sync.status.pendingWritesPaused' : 'sync.status.pending')
                            ],
                          ],
                          const SizedBox(height: 20),
                          Wrap(spacing: 10, runSpacing: 10, children: [
                            if (sync.connected && sync.vaultDownload)
                              OutlinedButton(
                                onPressed: sync.busy || sync.scopesChanged ? null : sync.checkCompatibility,
                                child: const LText('sync.compatibility.check'),
                              ),
                            if (sync.connected && sync.vaultDownload)
                              OutlinedButton(
                                  onPressed: sync.busy || sync.scopesChanged || sync.needsPassword || sync.status['password_state'] == 'pending_publish'
                                      ? null
                                      : () => sync
                                          .interact(() => _initial(context)),
                                  child: const LText('sync.actions.reconnect')),
                            if (sync.connected)
                              OutlinedButton(
                                  onPressed: sync.busy || sync.scopesChanged
                                      ? null
                                      : () =>
                                          sync.interact(() => _toggle(context)),
                                  child: LText(
                                      sync.settings['automatic'] == true
                                          ? 'sync.actions.pause'
                                          : 'sync.actions.resume')),
                            if (sync.configured)
                              OutlinedButton(
                                onPressed: sync.busy ? null : () => sync.interact(() => _manageRemoteStorage(context)),
                                child: const LText('sync.storage.manage'),
                              ),
                            if (sync.configured)
                              OutlinedButton(
                                onPressed: sync.busy ? null : () => sync.interact(() => _editStorageLimit(context)),
                                child: const LText('sync.storage.limit'),
                              ),
                            if (sync.configured)
                              TextButton(
                                  onPressed: sync.busy || sync.scopesChanged
                                      ? null
                                      : () => sync
                                          .interact(() => _configure(context)),
                                  child: const LText('sync.actions.configure')),
                            if (sync.configured)
                              TextButton(
                                  onPressed: sync.busy || sync.scopesChanged
                                      ? null
                                      : () => sync
                                          .interact(() => _disconnect(context)),
                                  child:
                                      const LText('sync.actions.disconnect')),
                          ]),
                        ])),
                if (sync.unlocked && sync.configured && !sync.usesGoogleDrive) ...[
                  const SizedBox(height: 20),
                  AppPanel(
                    title: tr('sync.template.title'),
                    subtitle: tr('sync.template.description'),
                    icon: Icons.upload_outlined,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        if (_uploadingTemplate) ...[
                          const LinearProgressIndicator(),
                          const SizedBox(height: 12),
                        ],
                        OutlinedButton.icon(
                          onPressed: sync.busy || sync.writesPaused ? null : () => sync.interact(() async {
                            if (await requireTouchId(context, reason: 'sync.template.upload')) {
                              await sync.publishTemplate();
                            }
                          }),
                          icon: const Icon(Icons.upload_outlined),
                          label: const LText('sync.template.upload'),
                        ),
                        if (sync.templateUploadedAt case final uploaded?) ...[
                          const SizedBox(height: 8),
                          LText('sync.template.lastUpload', args: {
                            'time': MaterialLocalizations.of(context).formatTimeOfDay(TimeOfDay.fromDateTime(uploaded)),
                          }),
                        ],
                        if (sync.templateError.isNotEmpty)
                          AppNotice(sync.templateError, icon: Icons.error_outline_rounded),
                      ],
                    ),
                  ),
                ],
                if (sync.configured) ...[
                  const SizedBox(height: 20),
                  AppPanel(child: ExpansionTile(
                    initiallyExpanded: false,
                    tilePadding: EdgeInsets.zero,
                    childrenPadding: const EdgeInsets.only(top: 12),
                    shape: const Border(),
                    collapsedShape: const Border(),
                    leading: const Icon(Icons.settings_outlined),
                    title: const LText('sync.configuration.title'),
                    subtitle: LText(sync.scopesChanged ? 'sync.scope.unsaved' : 'sync.configuration.help'),
                    children: [Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                      AppFieldRow(label: tr('sync.configuration.address'),
                        child: SelectableText(sync.settings['root'].toString())),
                      if (sync.usesGoogleDrive)
                        AppFieldRow(label: tr('sync.googleDrive.folder'), child: Text(sync.settings['label'].toString()))
                      else SyncScopeTable(policy: sync.scopeDraft ?? sync.policy,
                        onChanged: sync.busy || !sync.unlocked ? null : sync.updateScopes),
                      if (sync.scopesChanged) ...[
                        const SizedBox(height: 12),
                        const LText('sync.scope.unsaved'),
                        if (sync.scopeSaveError.isNotEmpty) ...[
                          const SizedBox(height: 8),
                          AppNotice(sync.scopeSaveError),
                        ],
                        const SizedBox(height: 12),
                        Align(alignment: Alignment.centerRight, child: Wrap(spacing: 12, runSpacing: 8, children: [
                          TextButton(onPressed: sync.busy ? null : sync.discardScopes, child: const LText('common.cancel')),
                          FilledButton.icon(onPressed: sync.busy || !sync.unlocked ? null : () async {
                            if (await sync.saveScopes() && context.mounted && sync.unlocked) {
                              ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: LText('sync.scope.saved')));
                            }
                          }, icon: const Icon(Icons.save_outlined), label: const LText('common.save')),
                        ])),
                      ],
                      if (sync.vaultUpload) ...[
                        const SizedBox(height: 12),
                        if (sync.usesGoogleDrive)
                          const LText('sync.googleDrive.retention', args: {'count': GoogleDriveSync.retainedSnapshots})
                        else LText('sync.cleanup.policy', args: {
                          'dailyCount': (sync.settings['daily_history_count'] as num?)?.toInt() ?? 5}),
                      ],
                    ])],
                  )),
                ],
                if (sync.hasPreview) ...[
                  const SizedBox(height: 20),
                  AppPanel(
                      title: tr('sync.preview.title'),
                      subtitle: tr('sync.preview.help'),
                      icon: Icons.compare_arrows,
                      child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            if (sync.busy && !_uploadingTemplate) ...[
                              const LinearProgressIndicator(),
                              const SizedBox(height: 8),
                              LText(sync.progress.isEmpty
                                  ? 'sync.progress.working'
                                  : sync.progress),
                              const SizedBox(height: 16)
                            ],
                            LText('sync.preview.counts', args: {
                              'local': sync.preview['local_count'],
                              'remote': sync.preview['remote_count'],
                              'result': sync.preview['result_count']
                            }),
                            if (sync.preview['remote_present'] == true) ...[
                              const SizedBox(height: 8),
                              LText('sync.host.remote', args: {'name':
                                (sync.preview['remote_host_name']?.toString() ?? '').isEmpty
                                  ? tr('sync.host.unknown') : sync.preview['remote_host_name']}),
                            ],
                            const SizedBox(height: 8),
                            LText('sync.preview.differences', args: {
                              'local': sync.preview['local_only'],
                              'remote': sync.preview['remote_only'],
                              'conflicts': sync.conflicts.length
                            }),
                            if ((sync.preview['possible_duplicates'] as num? ??
                                    0) >
                                0) ...[
                              const SizedBox(height: 12),
                              LText('sync.preview.duplicates', args: {
                                'count': sync.preview['possible_duplicates']
                              })
                            ],
                            if (sync.preview['initial'] == true) ...[
                              const SizedBox(height: 10),
                              LText('sync.strategy.${sync.preview['strategy']}')
                            ],
                            if (sync.preview['password_updated'] == true) ...[
                              const SizedBox(height: 12),
                              AppNotice(tr('sync.password.preview', args: {'version': sync.preview['control_revision']})),
                            ],
                            if (sync.preview['independent_password_confirmed'] == true) ...[
                              const SizedBox(height: 12),
                              AppNotice(tr('sync.password.independentPreview')),
                            ],
                            if (sync.preview['remote_present'] == false) ...[
                              const SizedBox(height: 10),
                              const LText('sync.preview.remoteEmpty')
                            ],
                            const SizedBox(height: 18),
                            if (sync.conflicts.length > sync.decisions.length) ...[
                              LText('sync.diff.unresolved', args: {
                                'count': sync.conflicts.length - sync.decisions.length,
                              }),
                              const SizedBox(height: 10),
                            ],
                            _diffTable(context),
                            for (final conflict in sync.conflicts.where((conflict) =>
                                (sync.preview['changes'] as List? ?? []).any((row) => row['key'] == conflict['key'])))
                              _conflict(conflict, context),
                            const SizedBox(height: 20),
                            Wrap(
                                alignment: WrapAlignment.end,
                                spacing: 12,
                                runSpacing: 10,
                                children: [
                                  TextButton(
                                      onPressed:
                                          sync.busy ? null : sync.cancelPreview,
                                      child: const LText(
                                          'sync.actions.cancelPreview')),
                                  FilledButton(
                                      onPressed: sync.busy || sync.scopesChanged ||
                                              sync.decisions.length !=
                                                  sync.conflicts.length
                                          ? null
                                          : () => sync
                                              .interact(() => _apply(context)),
                                      child: const LText('sync.actions.apply'))
                                ]),
                          ]))
                ],
                if (sync.backupPath.isNotEmpty ||
                    sync.remoteBackupPath.isNotEmpty) ...[
                  const SizedBox(height: 20),
                  AppPanel(
                      title: tr('sync.backup.title'),
                      icon: Icons.restore_outlined,
                      child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            if (sync.backupPath.isNotEmpty) ...[
                              const LText('sync.backup.local'),
                              const SizedBox(height: 8),
                              SelectableText(sync.backupPath)
                            ],
                            if (sync.remoteBackupPath.isNotEmpty) ...[
                              const SizedBox(height: 12),
                              const LText('sync.backup.remote'),
                              const SizedBox(height: 8),
                              SelectableText(sync.remoteBackupPath)
                            ],
                          ]))
                ],
              ]));
}
