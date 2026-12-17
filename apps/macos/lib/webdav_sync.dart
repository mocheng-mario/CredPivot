import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'agent_bridge.dart';
import 'app_ui.dart';
import 'credential_confirm.dart';
import 'touch_id_gate.dart';
import 'android_webdav.dart';
import 'google_drive_setup.dart';
import 'aws_s3_setup.dart';
import 'cloud_channel_setup.dart';
import 'cloud_channel_transport.dart';
import 'cloud_revision_sync.dart';
import 'aws_s3_sync.dart';
import 'remote_lock.dart';
import 'google_drive_sync.dart';
import 'sync_scopes.dart';
import 'sync_schedule.dart';
import 'sync_monitor.dart';
import 'sync_ciphertext.dart';

enum VaultVersionVerdict { unchanged, needsFull, unavailable }

/// 生命周期属于 App，而非侧边栏页面；离开同步页后仍可同步，锁定则取消网络操作。
class WebDavSync extends ChangeNotifier with WidgetsBindingObserver {
  WebDavSync({AwsS3Sync? awsS3, SyncMonitor? monitor})
      : _s3 = awsS3 ?? AwsS3Sync.instance,
        _ownsMonitor = monitor == null,
        monitor = monitor ?? SyncMonitor();
  final AwsS3Sync _s3;
  final bool _ownsMonitor;
  bool _disposed = false;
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
  bool get usesRevisionCloud=>settings['provider']==revisionProvider;
  bool get manualCloud=>usesS3||usesRevisionCloud;
  bool get usesS3 => settings['provider'] == awsS3Provider;
  bool get _usesNutstoreWebDav => !usesGoogleDrive && !manualCloud && (settings['provider'] == 'nutstore' ||
      Uri.tryParse(settings['root']?.toString() ?? '')?.host.toLowerCase() == 'dav.jianguoyun.com');
  bool _nutstoreLockEnabled = false;
  bool _lockJournalBlocked = false;
  bool _recoverReleaseOnUnlock = false;
  bool get nutstoreLockEnabled => _nutstoreLockEnabled;
  bool get lockJournalBlocked => _lockJournalBlocked;
  bool get canUploadVault => vaultUpload && (_usesNutstoreWebDav
      ? _nutstoreLockEnabled && !_lockJournalBlocked : !writesPaused);
  bool get _manualConfirmationPending => _usesNutstoreWebDav && canUploadVault &&
      _manualPreviewLocation == settings['location'];
  bool get anyDownload => syncScopeNames.keys.any((kind) => scopeSupported(kind) && scopeEnabled(policy, kind, 'download'));
  bool get settingsDownload => !usesGoogleDrive && !manualCloud && syncScopeNames.keys.any((kind) => kind != 'vault' && scopeSupported(kind) && scopeEnabled(policy, kind, 'download'));
  Map<String, dynamic>? _remote;
  bool unlocked = false, busy = false, _started = false, _attention = false;
  bool _compatibilityBlocked = false;
  bool storageUploadPaused = false;
  bool _interacting = false;
  int _epoch = 0, _failures = 0;
  final _schedule = SyncSchedule();
  final SyncMonitor monitor;
  Duration _retryAfter = Duration.zero, _serverRetryAfter = Duration.zero;
  String? _retryLocation;
  void _syncRetryLocation(Object? next) {
    final value=next is String ? next : null;
    if(value==_retryLocation)return;
    _retryLocation=value;
    _retryAfter=Duration.zero; _serverRetryAfter=Duration.zero; _failures=0;
  }
  bool _ownChange = false;
  bool _rebasing = false;
  String? _manualPreviewLocation;
  Timer? _timer;
  RemoteLock? _remoteLock;
  String? _remoteLockKey;
  Duration _lockedVersionDue = Duration.zero;
  ({String location, String revision, Duration interval})? _lockedVersionCheck;
  bool _checkingLockedVersion = false;
  String? _remoteChangedWhileLocked;
  bool _storageBusy = false;
  int _storageRevision = 0;
  String error = '', backupPath = '', remoteBackupPath = '';
  Map<String, dynamic>? backupUsage;
  String backupKind = 'ovb';
  String cleanupNotice = '';
  String settingsNotice = '';
  String templateError = '';
  DateTime? templateUploadedAt;
  String progress = '', lastResult = '';
  String compatibilityResult = '', versionCheckResult = '';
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
  List<Map<String, dynamic>> get unresolvedConflicts {
    final choices = decisions;
    return conflicts.where((conflict) {
      final side = choices[conflict['key']];
      return side != 'local' && side != 'remote';
    }).toList();
  }
  bool get canApplyPreview => unlocked && hasPreview && !busy && !scopesChanged && unresolvedConflicts.isEmpty;

  @override
  void notifyListeners() {
    // Async finally blocks may still unwind after the session has been retired.
    if (!_disposed) super.notifyListeners();
  }

  @override
  void dispose() {
    if (_disposed) return;
    stop();
    _disposed = true;
    _refreshAgain = false;
    onFailure = null;
    monitor.clear(notify: false);
    if (_ownsMonitor) monitor.dispose();
    super.dispose();
  }

  void start() {
    if (_disposed || _started) return;
    _started = true;
    WidgetsBinding.instance.addObserver(this);
    AgentBridge.vaultChanges.addListener(_changed);
    _timer = Timer.periodic(const Duration(seconds: 5), (_) => _automatic());
  }

  void stop() {
    if (_disposed) return;
    // Invalidate even locked-session reads, not only an unlocked -> locked transition.
    _epoch++;
    _timer?.cancel();
    _timer = null;
    AgentBridge.vaultChanges.removeListener(_changed);
    WidgetsBinding.instance.removeObserver(this);
    _started = false;
    setUnlocked(false);
    _lockedVersionCheck = null;
  }

  void _changed() {
    if (_disposed || _ownChange) return;
    versionCheckResult='';
    _schedule.changed();
    if (busy) return;
    // 业务数据变化后旧预览不能继续应用，需重新生成；Agent 也会检查内容指纹。
    preview = {};
    _remote = null;
    if (unlocked) refresh().catchError((Object _) {});
    notifyListeners();
  }

  void setUnlocked(bool value) {
    if (_disposed || unlocked == value) return;
    unlocked = value;
    _epoch++;
    _recoverReleaseOnUnlock = value;
    versionCheckResult='';
    _schedule.resetSession();
    if (!value) {
      monitor.clear(notify:false);
      final location = settings['location'];
      final revision = (status['known_head'] as Map?)?['revision'];
      _lockedVersionCheck = null;
      _remoteChangedWhileLocked = null;
      if (connected && !usesGoogleDrive && !manualCloud && vaultDownload && settings['automatic'] == true &&
          location is String && revision is String) {
        final seconds = ((settings['interval_seconds'] as num?)?.toInt() ?? 300).clamp(60, 86400).toInt();
        final interval = Duration(seconds: seconds);
        _lockedVersionCheck = (location: location, revision: revision, interval: interval);
        _lockedVersionDue = _schedule.now + interval;
      }
      preview = {};
      status = {};
      settings = {};
      scopeDraft = null;
      scopeSaveError = '';
      _remote = null;
      _remoteLock = null;
      _remoteLockKey = null;
      error = '';
      errorRecord = null;
      backupPath = '';
      backupUsage = null;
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
      _lockedVersionCheck = null;
      _schedule.wake('unlock');
      refresh().catchError((Object _) {});
    }
    // 调用者可能正在构建页面，通知放到本帧之后。
    final epoch = _epoch;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!_disposed && epoch == _epoch) notifyListeners();
    });
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && unlocked) _schedule.wake('foreground');
  }

  Future<Map<String, dynamic>> _invoke(String method, [Map<String, dynamic>? args]) async {
    if (_disposed) throw StateError('WebDavSync is disposed');
    final epoch = _epoch;
    final drive = GoogleDriveSync.instance;
    if (method == 'webdavSettings') {
      final payload = await _agent({'type': 'app_settings_get'});
      if (_disposed || epoch != _epoch) throw StateError('Sync session changed');
      final config = payload['settings'] as Map;
      if (config[awsS3Provider] case final Map aws) return AwsS3Sync.present(aws);
      if(config[revisionProvider] case final Map c)return RevisionCloud.present(c);
      final active = drive.presentIfConfigured(config);
      if (active.isNotEmpty) return active;
    } else if (method == 'webdavCancel') {
      _s3.cancel();RevisionCloud.instance.cancel();
      drive.cancel();
    } else if(usesRevisionCloud||args?['provider']==revisionProvider){return RevisionCloud.instance.invoke(method,settings,args);
    } else if (usesS3 || args?['provider'] == awsS3Provider) {
      return _s3.invoke(method, settings, args);
    } else if (usesGoogleDrive || args?['provider'] == googleDriveProvider) {
      return drive.invoke(method, settings, args);
    }
    if (Platform.isAndroid) return AndroidWebDav.instance.invoke(method, args);
    return Map<String, dynamic>.from(await _channel.invokeMethod<Map>(method, args) ?? {});
  }
  Future<Map<String, dynamic>> _native(String method, [Map<String, dynamic>? args]) => _invoke(method, args);
  Future<Map<String, dynamic>> _agent(Map<String, dynamic> args) async {
    if (_disposed) throw StateError('WebDavSync is disposed');
    return AgentBridge.payloadOf(await AgentBridge.request(args));
  }
  ({int epoch,Future<void> flight})? _refreshFlight;
  bool _refreshAgain=false;
  Future<void> refresh() {
    if(_disposed || !unlocked)return Future.value();
    final epoch=_epoch, old=_refreshFlight;
    if(old!=null && old.epoch==epoch){_refreshAgain=true;return old.flight;}
    _refreshAgain=false;
    final flight=() async {
      do {
        _refreshAgain=false;
        try {
          await _refreshState();
        } catch (_) {
          if (!_disposed && epoch == _epoch) rethrow;
        }
      } while(!_disposed && _refreshAgain && unlocked && epoch==_epoch);
    }().whenComplete((){if(_refreshFlight?.epoch==epoch)_refreshFlight=null;});
    _refreshFlight=(epoch:epoch,flight:flight);
    return flight;
  }
  Future<void> _refreshState() async {
    if (_disposed || !unlocked) return;
    final epoch = _epoch;
    bool current() => !_disposed && unlocked && epoch == _epoch;
    final nextSettings = await _native('webdavSettings');
    if (!current()) return;
    final nextPolicy = await loadSyncScopes(nextSettings['location']?.toString() ?? '');
    if (!current()) return;
    final nextStatus = await _agent({'type': 'sync_status'});
    if (!current()) return;
    final hostInfo = await AgentBridge.syncHostInfo();
    if (!current()) return;
    if (_remoteChangedWhileLocked != nextSettings['location']) _remoteChangedWhileLocked = null;
    if (settings['location'] != nextSettings['location']) {
      _resetCompatibility();
      versionCheckResult='';
      templateError = '';
      templateUploadedAt = null;
      scopeDraft = null;
      scopeSaveError = '';
      _remote = null;
      preview = {};
      cleanupNotice = '';
      settingsNotice = '';
      storageUploadPaused = false;
      _syncRetryLocation(nextSettings['location']);
    }
    if (writesPaused != (nextSettings['writes_paused'] == true)) {
      preview = {};
      _attention = false;
      lastResult = '';
    }
    settings = nextSettings;
    await _loadNutstoreLockEnabled();
    if (!current()) return;
    policy = nextPolicy;
    if (scopeDraft != null && sameSyncScopes(scopeDraft!, policy)) {
      scopeDraft = null;
      scopeSaveError = '';
    }
    if (nextStatus['pending_upload'] != true) compatibilityPendingResult = '';
    status = {...nextStatus, ...hostInfo};
    unawaited(_recoverNutstoreRelease());
    notifyListeners();
  }

  void _automatic() {
    if (_disposed) return;
    final now = _schedule.now;
    if (!unlocked) {
      unawaited(_checkLockedRemoteVersion(now));
      return;
    }
    if (busy || _checkingLockedVersion || _storageBusy || _showingFailure || _interacting || now < _retryAfter) return;
    // 快速重新解锁时，旧会话可能还在写入待释放记录。
    if (_recoverReleaseOnUnlock && _usesNutstoreWebDav) {
      unawaited(_recoverNutstoreRelease());
      return;
    }
    if (manualCloud || !configured ||
        !anyDownload ||
        settings['automatic'] != true ||
        !_schedule.ready) {
      return;
    }
    if (!vaultDownload || !connected || _attention || _compatibilityBlocked || needsPassword || hasPreview || _manualConfirmationPending) {
      if (settingsDownload) _run(_syncSettings, vaultOperation: false, allowBackground: true, trigger: _schedule.cause);
    } else { check(trigger: _schedule.cause); }
  }

  Future<void> _checkLockedRemoteVersion(Duration now) async {
    final check = _lockedVersionCheck;
    if (check == null || busy || _checkingLockedVersion || _remoteChangedWhileLocked != null ||
        now < _lockedVersionDue || now < _serverRetryAfter) return;
    _checkingLockedVersion = true;
    _lockedVersionDue = now + check.interval;
    final epoch = _epoch;
    try {
      final result = await _channel.invokeMapMethod<String, dynamic>('webdavReadRemoteVersion', {'location': check.location});
      final revision = result?['revision'];
      if (epoch == _epoch && !unlocked && result?['location'] == check.location && revision is String &&
          revision.toLowerCase() != check.revision.toLowerCase()) {
        _remoteChangedWhileLocked = check.location;
      }
    } catch (e) {
      if (epoch == _epoch && !unlocked) _recordRateLimit(e);
    } finally {
      _checkingLockedVersion = false;
    }
  }

  Future<void> _run(Future<void> Function(int epoch) action,
      {bool vaultOperation = true, bool scheduleNext = true, bool allowBackground = false, String? trigger}) async {
    if (busy || !unlocked || _showingFailure) return;
    final epoch = _epoch;
    final location = settings['location'];
    bool current() => unlocked && epoch == _epoch && settings['location'] == location;
    busy = true;
    if (scheduleNext) _schedule.started();
    if (vaultOperation) {
      versionCheckResult='';
      error = '';
      errorRecord = null;
      lastResult = '';
      compatibilityPendingResult = '';
    }
    progress = 'sync.progress.working';
    SyncRun? trace;
    var started = false;
    var failed = false;
    String? compatibilityFailure;
    Object? compatibilityFailureLocation;
    try {
      notifyListeners();
      if (!current()) return;
      if (trigger != null) trace = await monitor.begin(trigger);
      if (!current()) return;
      await AgentBridge.withVaultOperation(() async {
        if (!current()) return;
        started = true;
        await action(epoch);
      }, allowBackground: allowBackground);
      if (started && epoch == _epoch && vaultOperation) {
        _failures = 0;
        if (vaultOperation) _attention = false;
        // 清理虽不影响同步成功，但服务端限流仍约束整条连接，不能在成功收尾时清掉。
        _retryAfter = _serverRetryAfter;
      }
    } catch (e) {
      if (epoch == _epoch && unlocked && (started || current())) {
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
      final cancelled = epoch != _epoch || (!started && !current());
      if (!cancelled && scheduleNext) {
        _schedule.finished(Duration(seconds: (settings['interval_seconds'] as num?)?.toInt() ?? 300));
      }
      if (trace != null) unawaited(monitor.finish(trace, failed: failed, cancelled: cancelled));
      busy = false;
      progress = '';
      final sameConnection = compatibilityFailure == null || compatibilityFailureLocation == settings['location'];
      final handler = failed && !cancelled && unlocked && sameConnection ? onFailure : null;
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
        ['sync.errors.localChanged', 'sync.errors.previewExpired', 'sync.lock.previewChanged'].contains(problem.message);
    final retryable = localChanged || (problem is PlatformException && const [
      'sync_network', 'sync.errors.network', 'sync.errors.timeout', 'sync.errors.rateLimited', 'sync.errors.server',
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
    _retryAfter = _schedule.now + Duration(seconds: serverDelay is num
        ? serverDelay.toInt().clamp(60, 86400).toInt()
        : (60 * (1 << _failures.clamp(0, 6).toInt())).clamp(60, 3600).toInt());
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
    if (error is AgentException) {
      if (error.code == 'locked') return tr('sync.errors.locked');
      return AgentBridge.friendlyMessage(error);
    }
    if (error is PlatformException) {
      final message = error.message;
      if (error.code == 'locked') return tr('sync.errors.locked');
      if (error.code == 'sync_error' && message != null) return tr(message);
      if (message != null && message.isNotEmpty) return message;
      if (error.code == 'sync_network') return tr('sync.errors.network');
      if (error.code.startsWith('sync.')) return tr(error.code);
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
    final until = _schedule.now + Duration(
        seconds:
            seconds is num ? seconds.toInt().clamp(1, 86400).toInt() : 120);
    if (until > _serverRetryAfter) _serverRetryAfter = until;
    if (_serverRetryAfter > _retryAfter) _retryAfter = _serverRetryAfter;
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
    if (!unlocked || busy || _storageBusy || epoch != _epoch || settings['location'] != location) {
      throw _storageError('sync.cleanup.changed');
    }
    _storageBusy = true;
    try {
      final result = await AgentBridge.withVaultOperation(() => _native('webdavStorage', {
        'location': location, 'allow_delete': connected && !_usesNutstoreWebDav && canUploadVault,
        if (selected != null) 'selected': selected,
      }));
      if (!unlocked || epoch != _epoch || settings['location'] != location) throw _storageError('sync.cleanup.changed');
      if (result['has_pending_moves'] is bool) {
        settings['has_pending_moves'] = result['has_pending_moves'] == true;
      }
      return result;
    } catch (e) {
      _recordRateLimit(e);
      if (selected != null && unlocked && epoch == _epoch && settings['location'] == location) {
        try { await refresh(); } catch (_) {}
      }
      rethrow;
    } finally {
      _storageBusy = false;
    }
  }

  Future<void> save(Map<String, dynamic> values) => _run((epoch) async {
        final saved = await _native('webdavSave', {
          ...values,
          'verify': values['verify'] != false,
        });
        if (epoch != _epoch) return;
            if (settings['location'] != saved['location']) {
          _resetCompatibility();
          templateError = '';
          templateUploadedAt = null;
          _syncRetryLocation(saved['location']);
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
    Map<String, dynamic>? source;
    try {
      monitor.stage('download');
      // Full fallback is unconditional. Keep only small metadata for Apply, not an
      // entire base64 OVB for as long as the user leaves a preview or password dialog open.
      source = await _native('webdavRead');
      if (!isCurrent()) return;
      if (source['not_modified'] == true || source['location'] != location) throw StateError('sync context changed');
      _remote = {for (final key in ['head','etag','location','empty','legacy_head'])
        if (source.containsKey(key)) key:source[key]};
      if (source['remote_ovb'] is String) monitor.transferred(source['remote_ovb'] as String, upload:false);
      if (source['remote_bytes'] is int) monitor.transferredBytes(source['remote_bytes'] as int, upload:false);
      monitor.stage('prepare');
      final result = await _agent({
        'type': 'sync_prepare',
        'location': location,
        'head': source['head'],
        if (manualCloud && source['etag'] is String) 's3_etag': usesRevisionCloud?boundRevision(source['etag'] as String):source['etag'],
        if (!manualCloud && source['etag'] is String) 'version_token': source['etag'],
        if (source['remote_file'] != null) 'remote_file': source['remote_file']
        else 'remote_ovb': source['remote_ovb'],
        if (source['legacy_head'] == true) 'legacy_head': true,
        if (!canUploadVault) 'download_only': true,
        if (strategy != null) 'strategy': strategy,
        'remote_password': remotePassword,
      });
      if (!isCurrent()) return;
      if (_compatibilityBlocked) _resetCompatibility();
      preview = result;
    } catch (_) {
      if (isCurrent()) rethrow;
    } finally {
      await SyncCiphertext.release(source?['remote_file']);
    }
  }

  Future<void> prepareInitial(String strategy, String remotePassword) =>
      _run((epoch) async {
        try {
          await _loadNutstoreLockEnabled();
          if (canUploadVault && !_usesNutstoreWebDav) await _native('webdavProbe');
          if (epoch == _epoch) {
            await _prepare(epoch,
                strategy: strategy, remotePassword: remotePassword);
          }
        } finally { await _syncSettings(epoch); }
      }, allowBackground: true, trigger:'manual');
  Future<void> confirmPasswordChange(String password) => _run((epoch) async {
        try {
          await _prepare(epoch, remotePassword: password);
          if (epoch == _epoch) await refresh();
        } finally { await _syncSettings(epoch); }
      }, allowBackground: true);
  // The comparison has no path to prepare/apply/pending/ACK, settings or retention.
  Future<VaultVersionVerdict> _probeVaultVersion(int epoch, {bool inspectLockJournal=false}) async {
    final location = settings['location'];
    final downloadOnly = !canUploadVault;
    bool eligible() => unlocked && !manualCloud && connected &&
        location is String && settings['location'] == location && status['location'] == location &&
        status['version_check_ready'] == true && vaultDownload && canUploadVault == !downloadOnly &&
        !hasPreview && !scopesChanged && !_attention && !_compatibilityBlocked && !needsPassword &&
        !_manualConfirmationPending && !_lockJournalBlocked && settings['has_pending_moves'] != true &&
        status['pending_upload'] != true && status['local_changes_retained'] != true;
    if (!eligible()) return VaultVersionVerdict.needsFull;
    if (inspectLockJournal && _usesNutstoreWebDav) {
      // Inspect only. In particular do not resume a pending head or release an owned remote lock.
      final lock = await _locks();
      if (await lock.headWritePending() || await lock.releasePending()) return VaultVersionVerdict.needsFull;
    }
    if (epoch != _epoch || !unlocked) return VaultVersionVerdict.unavailable;
    if (!eligible()) return VaultVersionVerdict.needsFull;
    monitor.stage('probe');
    final remote = await _native('webdavRead', {
      'head_only': true, 'compatibility_only': true, 'expected_location': location,
    });
    if (epoch != _epoch || !unlocked) return VaultVersionVerdict.unavailable;
    final token = remote['etag'];
    if (!eligible() || remote['location'] != location || token is! String || token.isEmpty ||
        remote['head'] is! Map || remote['head_only'] != true) return VaultVersionVerdict.needsFull;
    final result = await _agent({
      'type': 'sync_unchanged', 'location': location, 'head': remote['head'],
      'version_token': token, 'download_only': downloadOnly,
    });
    if (epoch != _epoch || !unlocked) return VaultVersionVerdict.unavailable;
    return result['unchanged'] == true && eligible()
        ? VaultVersionVerdict.unchanged : VaultVersionVerdict.needsFull;
  }

  Future<bool> _unchanged(int epoch) async {
    final verdict=await _probeVaultVersion(epoch);
    if (epoch!=_epoch || !unlocked) return true;
    if (verdict==VaultVersionVerdict.unchanged) {
      monitor.headOnly();
      if (_remoteChangedWhileLocked==settings['location']) _remoteChangedWhileLocked=null;
      storageUploadPaused=false;
      lastResult=tr(canUploadVault?'sync.result.upToDate':'sync.status.downloadChecked');
      notifyListeners();
      return true;
    }
    _remote = null;
    return false;
  }

  /// Explicit manual check. Do not use the full workflow, lock-maintenance or settings channels.
  Future<VaultVersionVerdict> checkVersionOnly() async {
    if (!unlocked || busy || _showingFailure || !connected || manualCloud || !vaultDownload || scopesChanged)
      return VaultVersionVerdict.unavailable;
    final epoch = _epoch;
    final location = settings['location'];
    bool current() => unlocked && epoch == _epoch && settings['location'] == location;
    busy = true;
    versionCheckResult = '';
    progress = 'sync.versionCheck.action';
    SyncRun? trace;
    var failed = false;
    try {
      notifyListeners();
      if (!current()) return VaultVersionVerdict.unavailable;
      trace = await monitor.begin('versionCheck');
      if (!current()) return VaultVersionVerdict.unavailable;
      monitor.stage('probe');
      if (_schedule.now < _serverRetryAfter) {
        throw PlatformException(code:'sync.errors.rateLimited',details:{
          'retry_after':(_serverRetryAfter-_schedule.now).inSeconds.clamp(1,86400)
        });
      }
      final verdict=await _probeVaultVersion(epoch,inspectLockJournal:true);
      if (!current()) return VaultVersionVerdict.unavailable;
      if (verdict==VaultVersionVerdict.unchanged) monitor.headOnly();
      versionCheckResult=tr(verdict==VaultVersionVerdict.unchanged
          ? 'sync.versionCheck.same' : 'sync.versionCheck.needsFull');
      return verdict;
    } catch (problem) {
      failed=true;
      if(current()) {
        _recordRateLimit(problem);
        versionCheckResult=tr('sync.versionCheck.failed',args:{'reason':_operationError(problem)});
      }
      return VaultVersionVerdict.unavailable;
    } finally {
      try {
        if (trace != null) await monitor.finish(trace, failed: failed, cancelled: !current());
      } finally {
        busy = false;
        progress = '';
        notifyListeners();
      }
    }
  }

  Future<void> check({String trigger='manual'}) => _run((epoch) async {
        if (_schedule.now < _serverRetryAfter) {
          throw PlatformException(code:'sync.errors.rateLimited', details:{
            'retry_after':(_serverRetryAfter-_schedule.now).inSeconds.clamp(1,86400)
          });
        }
        _attention = false;
        try {
          await refresh();
          if (vaultDownload && connected && epoch == _epoch && !hasPreview) {
            if (_usesNutstoreWebDav && await _guardNutstoreLock(epoch)) return;
            if (!_manualConfirmationPending && await _resumePending(epoch)) return;
            if (await _unchanged(epoch)) return;
            if (epoch != _epoch || !unlocked) return;
            await _prepare(epoch);
            final planId = preview['plan_id'];
            if (!manualCloud && epoch == _epoch && planId is String && conflicts.isEmpty &&
                (preview['bitwarden_cleanup_count'] ?? 0) == 0 &&
                preview['lineage_confirmation_required'] != true &&
                (!_usesNutstoreWebDav || (_canApplyAutomatically(preview) &&
                    (!_manualConfirmationPending || preview['download_only'] == true)))) {
              await _apply(epoch, planId, automatic: true);
            }
          }
        } finally { await _syncSettings(epoch); }
      }, allowBackground: true, trigger: trigger);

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
    Map<String, dynamic>? remoteSource;
    try {
      await AgentBridge.withVaultOperation(() async {
        // 独立读取，避免进入会确认待发布任务或自动应用的同步流程。
        final remote = await _native('webdavRead', {'compatibility_only': true});
        remoteSource = remote;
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
          if (remote['remote_file'] != null) 'remote_file': remote['remote_file']
          else 'remote_ovb': remote['remote_ovb'],
        });
        if (!isCurrent()) return;
        if (_compatibilityBlocked) {
          _compatibilityBlocked = false;
          _schedule.immediate();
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
      });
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
      await SyncCiphertext.release(remoteSource?['remote_file']);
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
    _schedule.immediate();
    notifyListeners();
    return saved;
  }

  Future<void> choose(String key, String side) async {
    final planId = preview['plan_id'];
    if (!unlocked || busy || planId is! String) return;
    final updated = {...decisions, key: side};
    final offset = (preview['changes_offset'] as num?)?.toInt() ?? 0;
    await _run((epoch) async {
      final result = await _agent({
        'type': 'sync_resolve',
        'plan_id': planId,
        'decisions': updated
      });
      if (epoch == _epoch && preview['plan_id'] == planId && result['plan_id'] == planId) {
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
      await AgentBridge.withVaultOperation(action, enabled: unlocked);
    } on AgentException catch (error) {
      if (error.code != 'locked') rethrow;
    } finally {
      _interacting = false;
    }
  }

  Future<void> backupForPreview(String planId) => _run((epoch) async {
    if(!Platform.isMacOS || manualCloud || preview['plan_id']!=planId || !unlocked || scopesChanged) return;
    final host=await AgentBridge.syncHostInfo();
    if(epoch!=_epoch || preview['plan_id']!=planId || !unlocked) return;
    final prepared=await _backupStage(planId,host['sync_host_name']?.toString()??'');
    if(epoch==_epoch && unlocked && preview['plan_id']==planId) {
      if(prepared['backup_path'] case final String path) {
        backupPath=path;backupKind=prepared['backup_kind']=='restore_point'?'restore_point':'ovb';
        final usage=prepared['backup_usage'];backupUsage=usage is Map?Map<String,dynamic>.from(usage):null;
      }
      lastResult=tr(prepared['backup_required']==true?'sync.prewrite.ready':'sync.prewrite.skipped');
    }
  },scheduleNext:false,trigger:'prewriteAction');

  Future<Map<String,dynamic>> _backupStage(String planId,String host) async {
    monitor.stage('prewrite'); progress='sync.prewrite.stage';notifyListeners();
    try {
      final r=await _agent({'type':'sync_backup_for_plan','plan_id':planId,'host_name':host});
      monitor.localBackup(r['local_backup_sample']);
      if(r['backup_ticket'] is! String || (r['backup_ticket'] as String).isEmpty || r['backup_required'] is! bool)
        throw AgentException('sync_error','sync.errors.previewExpired');
      return r;
    } on AgentException catch(e) {monitor.localBackup(e.details?['local_backup_sample']);rethrow;}
  }

  Future<void> apply(String planId, {Future<bool> Function()? reauthenticate}) => _run((epoch) async {
    try { await _apply(epoch, planId, reauthenticate: reauthenticate); } finally { await _syncSettings(epoch); }
  }, allowBackground: true, trigger:'manual');

  Future<void> cancelPreview() => _run((epoch) async {
        await _agent({'type': 'sync_cancel'});
        if (epoch == _epoch) {
          preview = {}; _remote = null;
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

  bool _sameStoredHead(Object? left, Object? right) {
    if (left == null && right == null) return true;
    if (left is! Map || right is! Map) return false;
    return lockCanonical(left) == lockCanonical(right);
  }

  Object? _remoteHead(Map<String, dynamic> remote) => remote['empty'] == true ? null : remote['head'];

  Future<File> _lockJournalFile() async {
    final String home;
    if (Platform.isAndroid) {
      final paths = await _channel.invokeMapMethod<String, dynamic>('androidPaths');
      final value = paths?['home'];
      if (value is! String || value.isEmpty) throw StateError('sync.lock.unknown');
      home = value;
    } else {
      final value = Platform.environment['HOME'];
      if (value == null || value.isEmpty) throw StateError('sync.lock.unknown');
      home = value;
    }
    final folder = Platform.isMacOS && kDebugMode ? '.credpivot-debug' : '.credpivot';
    return File('$home/$folder/remote-lock.json');
  }

  Future<LockHttpResult> _lockExchange(String location, LockExchange request) async {
    if (_disposed) return const LockHttpResult.unknown();
    try {
      final result = await _native('webdavLockHttp', {
        'location': location,
        'method': request.method,
        'path': request.path,
        if (request.destination != null) 'destination': request.destination,
        if (request.body != null) 'body_base64': base64Encode(request.body!),
      });
      final status = result['status'];
      final encoded = result['body_base64'];
      if (status is! int) return const LockHttpResult.unknown();
      return LockHttpResult(status, encoded is String ? base64Decode(encoded) : const <int>[]);
    } on PlatformException {
      return const LockHttpResult.unknown();
    }
  }

  Future<RemoteLock> _locks() async {
    final scope = LockScope(settings['location']?.toString() ?? '', settings['username']?.toString() ?? '', settings['root']?.toString() ?? '');
    if (_remoteLock != null && _remoteLockKey == scope.key) return _remoteLock!;
    _remoteLock = RemoteLock(await _lockJournalFile(), (request) => _lockExchange(scope.location, request), scope);
    _remoteLockKey = scope.key;
    return _remoteLock!;
  }

  Future<LockOutcome> _acquireNutstore(RemoteLock lock) async {
    final host = await AgentBridge.syncHostInfo();
    return lock.acquire(
      deviceName: host['sync_host_name']?.toString() ?? '',
      platform: Platform.isAndroid ? 'android' : 'macos');
  }

  void _showLock(LockOutcome outcome) {
    if (outcome.kind == 'busy') {
      lastResult = tr('sync.lock.busy', args: {
        'name': outcome.holder.isEmpty ? tr('sync.host.unknown') : outcome.holder,
        'time': outcome.createdAt.isEmpty ? tr('sync.host.unknown') : outcome.createdAt,
      });
    } else if (outcome.kind == 'retryable') {
      lastResult = tr('sync.lock.retryable');
    } else {
      lastResult = tr('sync.lock.unknown');
    }
    notifyListeners();
  }

  void _dropUploadablePreview() {
    if (preview['plan_id'] is String && preview['download_only'] != true) preview = {};
  }

  void _blockLockJournal() {
    _lockJournalBlocked = true;
    _nutstoreLockEnabled = false;
    _dropUploadablePreview();
    final notice = tr('sync.lock.journal');
    if (lastResult != notice) {
      lastResult = notice;
      notifyListeners();
    }
  }

  Future<void> _loadNutstoreLockEnabled() async {
    final location = settings['location'];
    final epoch = _epoch;
    if (!_usesNutstoreWebDav) {
      _nutstoreLockEnabled = false;
      _lockJournalBlocked = false;
      return;
    }
    try {
      final enabled = await (await _locks()).publishEnabled();
      if (epoch != _epoch || settings['location'] != location) return;
      _nutstoreLockEnabled = enabled;
      _lockJournalBlocked = false;
      if (!enabled) _dropUploadablePreview();
      if (lastResult == tr('sync.lock.journal')) lastResult = '';
    } catch (_) {
      if (epoch == _epoch && settings['location'] == location) _blockLockJournal();
    }
  }

  Future<void> _recoverNutstoreRelease() async {
    if (!_recoverReleaseOnUnlock || busy || _storageBusy || _showingFailure ||
        _checkingLockedVersion || _schedule.now < _serverRetryAfter) return;
    _recoverReleaseOnUnlock = false;
    if (!_usesNutstoreWebDav || _lockJournalBlocked) return;
    // 暂停自动同步也要归还上次未能释放的锁。这里不处理结果未明的 Head 写入。
    final epoch = _epoch, location = settings['location'];
    bool current() => epoch == _epoch && unlocked && settings['location'] == location;
    try {
      final lock = await _locks();
      final pending = await lock.releasePending();
      if (!current()) return;
      if (busy || _storageBusy || _showingFailure) {
        _recoverReleaseOnUnlock = true;
        return;
      }
      if (!pending) return;
      await _run((_) async {
        if (!await lock.release() && current()) _showLock(const LockOutcome('unknown'));
      }, vaultOperation: false, scheduleNext: false);
    } catch (_) {
      if (current()) _blockLockJournal();
    }
  }

  Future<void> setNutstoreLockEnabled(bool enabled) => _run((epoch) async {
        final location = settings['location'];
        if (location is! String || location.isEmpty) {
          throw PlatformException(code: 'sync.lock.unknown', message: tr('sync.lock.unknown'));
        }
        final lock = await _locks();
        await lock.setPublishEnabled(enabled);
        if (epoch != _epoch || !unlocked || settings['location'] != location) return;
        _nutstoreLockEnabled = enabled;
        preview = {};
        _remote = null;
        _schedule.immediate();
        lastResult = tr(enabled ? 'sync.lock.enabled' : 'sync.lock.disabled');
        notifyListeners();
        if (!enabled) await _guardNutstoreLock(epoch);
      }, vaultOperation: false, scheduleNext: false);

  Future<String?> _nutstoreUploadBlock() async {
    if (!_usesNutstoreWebDav) return null;
    await _loadNutstoreLockEnabled();
    if (_lockJournalBlocked) return 'sync.lock.journal';
    return _nutstoreLockEnabled ? null : 'sync.lock.disabled';
  }

  bool _canApplyAutomatically(Map<String, dynamic> plan) {
    final conflicts = plan['conflicts'];
    return (conflicts is! List || conflicts.isEmpty) &&
        (plan['bitwarden_cleanup_count'] ?? 0) == 0 &&
        plan['initial'] != true &&
        plan['password_updated'] != true &&
        plan['independent_password_confirmed'] != true &&
        plan['lineage_confirmation_required'] != true &&
        plan['remote_missing'] != true;
  }

  Future<void> _acknowledgeHead(String location, Object? head) async {
    try {
      await _agent({'type': 'sync_acknowledge', 'location': location, 'head': head});
    } catch (error) {
      final status = await _agent({'type': 'sync_status'});
      if (!_sameStoredHead(status['known_head'], head)) rethrow;
    }
  }

  Future<bool> _guardNutstoreLock(int epoch) async {
    final location = settings['location'];
    if (location is! String) return true;
    final RemoteLock lock;
    final bool headPending;
    try {
      lock = await _locks();
      headPending = await lock.headWritePending();
    } catch (_) {
      if (epoch == _epoch && settings['location'] == location) _blockLockJournal();
      return false;
    }
    if (epoch != _epoch || !unlocked || settings['location'] != location) return true;
    if (!headPending) {
      try {
        if (!canUploadVault) {
          if (!await lock.releaseAfterDisable()) _showLock(const LockOutcome('unknown'));
        } else if (await lock.releasePending() && !await lock.release()) {
          _showLock(const LockOutcome('unknown'));
          return true;
        }
      } catch (_) {
        if (epoch == _epoch && settings['location'] == location) _blockLockJournal();
      }
      return false;
    }
    final remote = await _native('webdavRead');
    await SyncCiphertext.release(remote['remote_file']);
    if (epoch != _epoch || !unlocked || settings['location'] != location || remote['location'] != location && remote['empty'] != true) {
      return true;
    }
    final pending = await lock.pendingHeads();
    final head = _remoteHead(remote);
    if (_sameStoredHead(head, pending.intended)) {
      await _acknowledgeHead(location, pending.intended);
      await lock.clearHeadWritePending();
      if (!await lock.release()) _showLock(const LockOutcome('unknown'));
      if (epoch != _epoch || !unlocked || settings['location'] != location) return true;
      await _completeSync(epoch, location, pending.intended, remote['etag']);
      return true;
    }
    _showLock(LockOutcome(_sameStoredHead(head, pending.base) ? 'retryable' : 'unknown'));
    if (_sameStoredHead(head, pending.base)) lastResult = tr('sync.lock.headPending');
    notifyListeners();
    // 应用旧 head 的仅下载计划也会消费 Agent 的待发布记录。
    return true;
  }

  Future<bool> _nutstoreBaseHeld(int epoch, String location, Object? expectedHead, RemoteLock lock,
      {required bool automatic}) async {
    final outcome = await _acquireNutstore(lock);
    if (outcome.kind == 'releasePending') {
      if (!await lock.release()) _showLock(const LockOutcome('unknown'));
      return false;
    }
    if (outcome.kind != 'acquired') {
      _showLock(outcome);
      if (automatic) preview = {};
      return false;
    }
    final Map<String, dynamic> remote;
    try {
      remote = await _native('webdavRead');
      await SyncCiphertext.release(remote['remote_file']);
    } catch (_) {
      try { await lock.release(); } catch (_) {}
      rethrow;
    }
    if (epoch != _epoch || !unlocked || settings['location'] != location) {
      await lock.release();
      return false;
    }
    if (_sameStoredHead(_remoteHead(remote), expectedHead)) return true;
    if (await lock.headWritePending()) {
      lastResult = tr('sync.lock.headPending');
      notifyListeners();
      return false;
    }
    final released = await lock.release();
    preview = {};
    _remote = null;
    if (epoch != _epoch || !unlocked || settings['location'] != location) return false;
    if (!automatic) {
      _manualPreviewLocation = location;
      throw AgentException('sync_error', 'sync.lock.previewChanged');
    }
    if (!released) {
      _showLock(const LockOutcome('unknown'));
      return false;
    }
    if (_rebasing) return false;
    await _prepare(epoch);
    if (epoch != _epoch || !unlocked || settings['location'] != location) return false;
    if (!_canApplyAutomatically(preview)) return false;
    final planId = preview['plan_id'];
    if (planId is! String) return false;
    _rebasing = true;
    try {
      await _apply(epoch, planId, automatic: true);
    } finally {
      _rebasing = false;
    }
    return false;
  }

  Future<Map<String, dynamic>?> _finishLockedPublish(int epoch, String location, Map<String, dynamic> request,
      Map<String, dynamic> published, RemoteLock lock) async {
    remoteBackupPath = published['remote_backup_path']?.toString() ?? '';
    monitor.stage('ack');
    progress = 'sync.progress.acknowledging';
    notifyListeners();
    await _acknowledgeHead(location, request['head']);
    await lock.clearHeadWritePending();
    if (!await lock.release()) _showLock(const LockOutcome('unknown'));
    if (epoch != _epoch || !unlocked || settings['location'] != location) return null;
    storageUploadPaused = false;
    return published;
  }

  Future<Map<String, dynamic>?> _sendLockedPublication(int epoch, String location, Map<String, dynamic> request) async {
    final lock = await _locks();
    final outcome = await _acquireNutstore(lock);
    if (outcome.kind == 'releasePending') {
      if (!await lock.release()) _showLock(const LockOutcome('unknown'));
      return null;
    }
    if (outcome.kind != 'acquired') {
      _showLock(outcome);
      return null;
    }
    final id = await lock.currentLockId();
    if (id == null) {
      _showLock(const LockOutcome('unknown'));
      return null;
    }
    try {
      final prepared = await _native('webdavPublish', {...request, 'lock_id': id, 'defer_head': true});
      if (epoch != _epoch || !unlocked || settings['location'] != location) {
        if (!await lock.headWritePending()) await lock.release();
        return null;
      }
      if (prepared['published'] == true) return await _finishLockedPublish(epoch, location, request, prepared, lock);
      if (prepared['prepared'] != true) {
        await lock.release();
        return null;
      }
      final commit = {...request}..remove('ovb');
      final checked = await _native('webdavPublish', {...commit, 'lock_id': id, 'commit_check': true});
      if (epoch != _epoch || !unlocked || settings['location'] != location) {
        if (!await lock.headWritePending()) await lock.release();
        return null;
      }
      if (checked['published'] == true) return await _finishLockedPublish(epoch, location, request, checked, lock);
      if (checked['checked'] != true) {
        await lock.release();
        return null;
      }
      await lock.markHeadWritePending(base: request['expected_head'], intended: request['head'] as Object);
      if (epoch != _epoch || !unlocked || settings['location'] != location) {
        await lock.clearHeadWritePending();
        await lock.release();
        return null;
      }
      final committed = await _native('webdavPublish', {
        ...commit,
        'lock_id': id,
        'commit_put': true,
        'head_exists': checked['head_exists'] == true,
        if (checked['staged_head'] is String) 'staged_head': checked['staged_head'],
      });
      if (committed['published'] == true && checked['remote_backup_path'] != null) {
        committed['remote_backup_path'] = checked['remote_backup_path'];
      }
      if (committed['head_not_attempted'] == true) {
        await lock.clearHeadWritePending();
        await lock.release();
        final code = committed['error'];
        if (code is String && code.isNotEmpty) {
          throw PlatformException(code: code, message: tr(code));
        }
        return null;
      }
      if (epoch != _epoch || !unlocked || settings['location'] != location || committed['published'] != true) return null;
      return await _finishLockedPublish(epoch, location, request, committed, lock);
    } on PlatformException {
      // 传输层抛出的错误可能发生在请求已经发出之后。只有 head_not_attempted 才表示确认没发出。
      if (!await lock.headWritePending()) {
        try { await lock.release(); } catch (_) {}
      }
      rethrow;
    } catch (error) {
      if (!await lock.headWritePending()) {
        try { await lock.release(); } catch (_) {}
      }
      rethrow;
    }
  }

  Future<Map<String, dynamic>?> _sendPublication(int epoch, String location, Map<String, dynamic> request) async {
    final block = await _nutstoreUploadBlock();
    if (block != null) {
      _dropUploadablePreview();
      lastResult = tr(block);
      notifyListeners();
      return null;
    }
    final limit = manualCloud ? null : await _readStorageLimit(location, epoch);
    if (epoch != _epoch || !unlocked || settings['location'] != location) return null;
    monitor.stage('publish');
    progress = 'sync.progress.uploading';
    notifyListeners();
    final payload = {
      ...request, 'location': location,
      if (limit != null) 'storage_limit_bytes': limit * _bytesPerMiB,
    };
    if (request['ovb'] is String) monitor.transferred(request['ovb'] as String, upload:true);
    if (request['ovb_bytes'] is int) monitor.transferredBytes(request['ovb_bytes'] as int, upload:true);
    if (_usesNutstoreWebDav) {
      if (!canUploadVault) return null;
      return _sendLockedPublication(epoch, location, payload);
    }
    final published = await _native('webdavPublish', payload);
    if (epoch != _epoch || !unlocked || settings['location'] != location || published['published'] != true) return null;
    remoteBackupPath = published['remote_backup_path']?.toString() ?? '';
    monitor.stage('ack');
    progress = 'sync.progress.acknowledging';
    notifyListeners();
    await _agent({'type': 'sync_acknowledge', 'location': location, 'head': request['head']});
    if (epoch != _epoch || !unlocked || settings['location'] != location) return null;
    storageUploadPaused = false;
    return published;
  }

  Future<void> _apply(int epoch, String planId,
      {bool automatic = false, Future<bool> Function()? reauthenticate}) async {
    final remote = _remote;
    final location = settings['location'];
    final block = _usesNutstoreWebDav ? await _nutstoreUploadBlock() : null;
    if (block != null && preview['download_only'] != true) {
      _dropUploadablePreview();
      lastResult = tr(block);
      notifyListeners();
      return;
    }
    if (_compatibilityBlocked || preview['plan_id'] != planId || remote == null ||
        location is! String || remote['location'] != location) {
      throw AgentException('sync_error', 'sync.errors.previewExpired');
    }
    monitor.stage('apply');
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
    if (_usesNutstoreWebDav && await _guardNutstoreLock(epoch)) return;
    final RemoteLock? heldLock;
    if (_usesNutstoreWebDav && preview['download_only'] != true) {
      if (!canUploadVault || preview['plan_id'] != planId) return;
      final lock = await _locks();
      heldLock = lock;
      if (!await _nutstoreBaseHeld(epoch, location, expectedHead, lock,
          automatic: automatic && _canApplyAutomatically(preview))) return;
    } else {
      heldLock = null;
    }
    bool current() => epoch == _epoch && unlocked && settings['location'] == location &&
        preview['plan_id'] == planId;
    var lockHandled = false;
    SyncCiphertext? outputFile;
    try {
      if (!current()) return;
      outputFile = await SyncCiphertext.create();
      if (!current()) return;
      if (manualCloud && expectedHead != null) {
        // The native plan chooses archive, read-only verification or no work. Never send a writable fallback.
        try { await _native('s3ProtectPrevious', {'plan_id':planId,'location':location}); }
        catch (_) { if (epoch==_epoch && preview['plan_id']==planId) { preview={}; _remote=null; } rethrow; }
        if (!current()) return;
      }
      final host=hostInfo['sync_host_name']?.toString()??'';
      // 手动同步在各平台最多重新认证一次；macOS 的两个阶段共享此机会。
      // 只重试 Agent 在写入前明确拒绝的请求。
      var retryAuth = automatic ? null : reauthenticate;
      Future<Map<String, dynamic>?> authorized(Future<Map<String, dynamic>> Function() action) async {
        try {
          return await action();
        } on AgentException catch (error) {
          final authenticate = retryAuth;
          if (error.code != 'auth_required' || authenticate == null) rethrow;
          retryAuth = null;
          if (!current() || !await authenticate() || !current()) return null;
          return action();
        }
      }
      final saved = Platform.isMacOS ? await authorized(() => _backupStage(planId, host)) : null;
      if (!current() || (Platform.isMacOS && saved == null)) return;
      monitor.stage('apply');progress='sync.progress.applying';notifyListeners();
      final request = {'type': saved==null?'sync_apply':'sync_apply_prepared', 'plan_id': planId,
        if(saved!=null)'backup_ticket':saved['backup_ticket'], 'host_name':host,
        'output_file':outputFile.ticket};
      final result = await authorized(() => _agent(request));
      if (result == null || epoch != _epoch || !unlocked) return;
      monitor.localBackup(result['local_backup_sample']);
      if (!automatic && _manualPreviewLocation == location) _manualPreviewLocation = null;
      preview = {};
      if (result['backup_path'] is String) {
        backupPath = result['backup_path'] as String;
        backupKind = result['backup_kind']=='restore_point'?'restore_point':'ovb';
        final usage = result['backup_usage'];
        backupUsage = usage is Map ? Map<String, dynamic>.from(usage) : null;
      }
      if (result['changed'] == true) {
        _ownChange = true;
        try { AgentBridge.notifyVaultChanged(); } finally { _ownChange = false; }
      }
      if (result['no_upload'] != true) {
        final published = await _sendPublication(epoch, location, {
          'etag': tag,
          'expected_head': expectedHead,
          'head': result['head'],
          if (result['ovb_file'] != null) 'ovb_file': result['ovb_file']
          else 'ovb': result['ovb'],
          if (result['ovb_bytes'] != null) 'ovb_bytes': result['ovb_bytes'],
        });
        if (published == null) return;
        cleanupHead = result['head'];
        cleanupTag = published['etag'];
      } else if (heldLock != null) {
        await heldLock.release();
      }
      lockHandled = true;
      await _completeSync(epoch, location, cleanupHead, cleanupTag,
        upToDate: result['no_upload'] == true && result['changed'] != true,
        gitIdentityPending: result['git_identity_update_pending'] == true);
    } catch (error) {
      if (epoch == _epoch && unlocked && error is AgentException) {
        monitor.localBackup(error.details?['local_backup_sample']);
      }
      rethrow;
    } finally {
      await outputFile?.dispose();
      // 包括备份后取消和会话失效。release 会保留 Head 写入结果未明的锁。
      if (heldLock != null && !lockHandled) {
        try { await heldLock.release(); } catch (_) {}
      }
    }
  }

  Future<void> _completeSync(int epoch, String location, dynamic cleanupHead, dynamic cleanupTag,
      {bool upToDate = false, bool gitIdentityPending = false}) async {
    _remote = null;
    if (epoch == _epoch) await refresh();
    if (epoch != _epoch || !unlocked || settings['location'] != location) return;
    if (_remoteChangedWhileLocked == location) _remoteChangedWhileLocked = null;
    if (status['pending_upload'] != true) storageUploadPaused = false;
    // 仅在远端发布/确认和状态刷新完成后展示成功；清理失败另行提示。
    lastResult = tr(!canUploadVault ? 'sync.status.downloadChecked' : upToDate ? 'sync.result.upToDate' : 'sync.result.completed');
    if (gitIdentityPending) {
      lastResult += '\n${tr('ssh.git.identity.updatePending')}';
    }
    notifyListeners();
    // 只有已验证并完成确认的远端版本才能作为清理依据；失败上传留到后续成功同步再处理。
    // 坚果云由待移动队列处理已确认的历史备份。
    if (epoch == _epoch &&
        unlocked &&
        connected &&
        canUploadVault &&
        !_usesNutstoreWebDav && !manualCloud &&
        status['pending_upload'] == false &&
        cleanupHead is Map &&
        cleanupTag is String) {
      try {
        monitor.stage('cleanup');
        progress = 'sync.progress.cleanup';
        notifyListeners();
        final meter=monitor.cleanupMeter;
        final cleaned = await _native('webdavCleanup',
            {'location': location, 'head': cleanupHead, 'etag': cleanupTag,
             if (Platform.isMacOS && meter!=null) 'cleanup_meter':meter});
        if (epoch == _epoch && cleaned['completed'] == true) cleanupNotice = '';
      } catch (e) {
        if (epoch != _epoch || !unlocked) return;
        _recordRateLimit(e);
        const reasons = {
          'sync.cleanup.deferred',
          'sync.cleanup.incomplete',
          'sync.cleanup.changed',
          'sync.cleanup.retireUnsupported',
          'sync.cleanup.deleteUnsupported',
          'sync.cleanup.probeCreateFailed',
          'sync.cleanup.probeReadbackFailed',
          'sync.cleanup.probeRemovalFailed',
        };
        // 清理异常独立展示，不把已成功的同步改成失败或暂停自动同步。
        if (e is PlatformException && reasons.contains(e.code)) {
          cleanupNotice = _operationError(e);
        } else if (e is PlatformException && const {
          'sync.errors.unauthorized', 'sync.errors.forbidden', 'sync.errors.rateLimited',
          'sync.errors.network', 'sync.errors.timeout', 'sync.errors.tls', 'sync.errors.server',
          'sync.errors.etagMissing', 'sync.errors.etagWeak', 'sync.errors.etagFormat',
        }.contains(e.code)) {
          cleanupNotice = tr('sync.cleanup.failedWithReason', args: {'reason': _operationError(e)});
        } else {
          cleanupNotice = tr('sync.cleanup.failed');
        }
      }
    }
  }

  Future<void> _syncSettings(int epoch) async {
    if (!settingsDownload) { settingsNotice = ''; return; }
    if (configured && epoch == _epoch && unlocked) {
      try {
        monitor.stage('settings');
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
  }, vaultOperation: false, scheduleNext: false, allowBackground: true);

  Future<void> pause(bool automatic) => _run((epoch) async {
        final saved =
            await _native('webdavSave', {...settings, 'automatic': automatic});
        if (epoch == _epoch) {
          settings = saved;
          _attention = false;
          _schedule.immediate();
        }
      }, scheduleNext: false);
  Future<void> disconnect() => _run((epoch) async {
        if (_usesNutstoreWebDav) {
          final location = settings['location'];
          final lock = await _locks();
          if (await lock.headWritePending()) {
            throw AgentException('sync_error', 'sync.lock.headPending');
          }
          if (epoch != _epoch || !unlocked || settings['location'] != location) return;
          if (!await lock.releaseAfterDisable()) {
            throw AgentException('sync_error', 'sync.lock.unknown');
          }
          if (epoch != _epoch || !unlocked || settings['location'] != location) return;
        }
        final removed = await _native('webdavRemove');
        if (epoch == _epoch) {
          settings = {};
          status = {};
          preview = {};
          _remote = null;
          _resetCompatibility();
          backupPath = '';
          backupUsage = null;
          remoteBackupPath = '';
          cleanupNotice = '';
          settingsNotice = '';
          templateError = '';
          templateUploadedAt = null;
          lastResult = removed['credential_cleanup_pending'] == true ? tr('sync.s3.detachedCredentialNotice') : '';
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
  List<Map<String, dynamic>> _storageRows = [];
  final _selected = <String>{};
  List<Map<String, dynamic>> _files = [];
  List<int> _missingVersions = [];
  bool _busy = true, _loaded = false, _unverified = false, _verifyDelete = false;
  String? _pendingDeleteDirectory;
  String _notice = '', _error = '';
  late int _storageRevision;

  bool get _valid => widget.sync.unlocked && widget.sync._epoch == widget.epoch &&
      widget.sync.settings['location'] == widget.location;

  @override
  void initState() {
    super.initState();
    _storageRevision = widget.sync._storageRevision;
    widget.sync.addListener(_refreshAfterMove);
    _load();
  }

  @override
  void dispose() {
    widget.sync.removeListener(_refreshAfterMove);
    super.dispose();
  }

  void _refreshAfterMove() {
    final revision = widget.sync._storageRevision;
    if (_busy || !_valid || widget.sync.busy || revision == _storageRevision) return;
    _storageRevision = revision;
    _notice = widget.sync.cleanupNotice;
    unawaited(_load());
  }

  Future<void> _load() async {
    setState(() { _busy = true; _error = ''; });
    try {
      final result = await widget.sync._remoteStorage(widget.location, widget.epoch);
      final rows = (result['files'] as List).map((row) => Map<String, dynamic>.from(row as Map)).toList();
      final files = rows.where((row) => row['role'] != 'pendingDelete' && (row['name'] as String).endsWith('.ovb')).toList();
      files.sort((first, second) {
        final current = (second['role'] == 'current' ? 1 : 0).compareTo(first['role'] == 'current' ? 1 : 0);
        if (current != 0) return current;
        final version = (second['sequence'] as int? ?? 0).compareTo(first['sequence'] as int? ?? 0);
        return version == 0 ? _compareByTime(first, second) : version;
      });
      if (!mounted || !_valid) return;
      setState(() {
        _files = files;
        _missingVersions = _findMissingVersions(files, result['recent_versions']);
        _storageRows = rows;
        _loaded = true;
        _unverified = result['unverified'] == true;
        _verifyDelete = result['verify_delete'] == true;
        _pendingDeleteDirectory = result['pending_delete_directory'] as String?;
        _selected.clear();
      });
    } catch (e) {
      if (mounted && _valid) setState(() {
        _files = [];
        _missingVersions = [];
        _storageRows = [];
        _loaded = false;
        _pendingDeleteDirectory = null;
        _selected.clear();
        _error = widget.sync._operationError(e);
      });
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  int _compareByTime(Map<String, dynamic> first, Map<String, dynamic> second) {
    final time = ((second['time_ms'] as num?) ?? 0).compareTo((first['time_ms'] as num?) ?? 0);
    return time == 0 ? (first['name'] as String).compareTo(second['name'] as String) : time;
  }

  List<int> _findMissingVersions(List<Map<String, dynamic>> files, Object? recent) {
    if (recent is! List || recent.isEmpty ||
        !files.any((row) => row['role'] == 'current' && row['sequence'] is int)) {
      return [];
    }
    final window = <int, String>{};
    for (final entry in recent) {
      if (entry is! Map || entry['sequence'] is! int || entry['revision'] is! String) return [];
      window[entry['sequence'] as int] = entry['revision'] as String;
    }
    final listed = <int>{};
    for (final row in files) {
      if (row['role'] == 'orphan') continue;
      final sequence = row['sequence'], revision = row['revision'];
      // 仍有快照的归属无法核对，或序号相同但 UUID 不同，最多展示各文件的版本号。
      if (sequence is! int || revision is! String ||
          (window.containsKey(sequence) && window[sequence] != revision)) {
        return [];
      }
      listed.add(sequence);
    }
    return window.keys.where((sequence) => !listed.contains(sequence)).toList()
      ..sort((first, second) => second.compareTo(first));
  }

  List<Object> _timelineRows() {
    final rows = <Object>[];
    var missingIndex = 0;
    void addMissingAbove(int sequence) {
      while (missingIndex < _missingVersions.length && _missingVersions[missingIndex] > sequence) {
        final last = _missingVersions[missingIndex++];
        var first = last;
        while (missingIndex < _missingVersions.length && _missingVersions[missingIndex] > sequence &&
            _missingVersions[missingIndex] == first - 1) {
          first = _missingVersions[missingIndex++];
        }
        rows.add((first: first, last: last));
      }
    }
    for (final file in _files) {
      addMissingAbove(file['sequence'] as int? ?? 0);
      rows.add(file);
    }
    addMissingAbove(0);
    return rows;
  }

  Future<void> _applySelection() async {
    final items = <String, String>{
      for (final row in _files)
        if (row['deletable'] == true && _selected.contains(row['id']))
          row['id'] as String: row['token'] as String,
    };
    if (items.isEmpty) return;
    final pendingDirectory = _pendingDeleteDirectory;
    final moving = pendingDirectory != null;
    final action = moving ? 'sync.storage.moveToPendingDelete' : 'common.delete';
    final title = moving ? action : 'sync.storage.deleteTitle';
    setState(() { _busy = true; _notice = ''; _error = ''; });
    try {
      ModalRoute<bool>? confirmationRoute;
      final confirmed = await showDialog<bool>(context: context, builder: (dialog) {
        confirmationRoute ??= ModalRoute.of<bool>(dialog);
        return AlertDialog(
          title: LText(title),
          content: LText(moving ? 'sync.storage.confirmMoveToPendingDelete'
              : widget.sync.usesGoogleDrive ? 'sync.storage.confirmDrive' : 'sync.storage.confirmDav',
              args: {'count': items.length, if (pendingDirectory != null) 'directory': pendingDirectory}),
          actions: [
            TextButton(onPressed: () => Navigator.pop(dialog, false), child: const LText('common.cancel')),
            FilledButton(onPressed: () => Navigator.pop(dialog, true), child: LText(action)),
          ],
        );
      });
      await confirmationRoute?.completed;
      if (confirmed != true || !mounted || !_valid ||
          !await requireTouchId(context, reason: title, confirmed: true)) return;
      if (!mounted || !_valid) return;
      try {
        final result = await widget.sync._remoteStorage(widget.location, widget.epoch, items);
        if (mounted && _valid) {
          _notice = [
            if ((result['deleted'] as num? ?? 0) > 0) tr('sync.storage.deleted', args: {'count': result['deleted']}),
            if ((result['moved'] as num? ?? 0) > 0) tr('sync.storage.movedToPendingDelete', args: {'count': result['moved']}),
            if ((result['retiring'] as num? ?? 0) > 0)
              tr(moving ? 'sync.storage.retiringForMove' : 'sync.storage.retiring', args: {'count': result['retiring']}),
          ].join('\n');
        }
      } catch (e) {
        if (mounted && _valid) {
          _notice = tr(moving ? 'sync.storage.moveToPendingDeleteFailed' : 'sync.storage.deleteFailed',
              args: {'reason': widget.sync._operationError(e), if (pendingDirectory != null) 'directory': pendingDirectory});
        }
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

  Future<void> _copyName(String name) async {
    var message = 'common.copied';
    try {
      await Clipboard.setData(ClipboardData(text: name));
    } on PlatformException {
      message = 'common.operationFailed';
    }
    if (mounted && _valid) setState(() => _notice = tr(message));
  }

  void _toggleFile(String id, bool selected) {
    setState(() {
      if (selected) { _selected.add(id); } else { _selected.remove(id); }
    });
  }

  /// 手机弹窗很窄，文件名、时间和状态分列，避免状态词被从中间折断。
  Widget _androidBackupTile(Map<String, dynamic> row, String title, String name, String status) {
    final removable = row['deletable'] == true;
    final id = row['id'] as String;
    final checked = _selected.contains(id);
    final canToggle = removable && !_busy;
    final muted = TextStyle(color: AppColors.muted, fontSize: 13, height: 1.35);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Checkbox(
          value: checked,
          visualDensity: VisualDensity.compact,
          onChanged: canToggle ? (value) => _toggleFile(id, value == true) : null,
        ),
        Expanded(child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: canToggle ? () => _toggleFile(id, !checked) : null,
          child: Padding(
            padding: const EdgeInsets.only(top: 10, bottom: 8),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(title, style: Theme.of(context).textTheme.titleSmall),
              const SizedBox(height: 4),
              Text(name, style: Theme.of(context).textTheme.bodyMedium),
              const SizedBox(height: 4),
              Text(widget.formatTime(row['time_ms']), style: muted),
              const SizedBox(height: 2),
              Wrap(spacing: 6, runSpacing: 2, crossAxisAlignment: WrapCrossAlignment.center, children: [
                Text(_formatBytes(row['bytes'] as num?), style: muted),
                Text('·', style: muted),
                Text(status, style: muted),
              ]),
            ]),
          ),
        )),
        IconButton(
          tooltip: tr('sync.storage.copyFileName'),
          icon: const Icon(Icons.copy_outlined),
          onPressed: _busy ? null : () => _copyName(name),
        ),
      ]),
    );
  }

  Widget _androidStorageActions(BuildContext context, {required bool valid, required Set<String> suggested, required String? pendingDirectory}) {
    final ready = !_busy && valid;
    final buttonStyle = TextButton.styleFrom(padding: const EdgeInsets.symmetric(horizontal: 8), visualDensity: VisualDensity.compact);
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Row(children: [
        Expanded(child: OutlinedButton(
          style: buttonStyle,
          onPressed: ready && suggested.isNotEmpty ? () => setState(() => _selected.addAll(suggested)) : null,
          child: const LText('sync.storage.selectSuggested', maxLines: 2, textAlign: TextAlign.center),
        )),
        const SizedBox(width: 8),
        Expanded(child: FilledButton(
          style: buttonStyle,
          onPressed: ready && _selected.isNotEmpty ? _applySelection : null,
          child: LText(pendingDirectory == null ? 'common.delete' : 'sync.storage.moveToPendingDelete', maxLines: 2, textAlign: TextAlign.center),
        )),
      ]),
      const SizedBox(height: 4),
      Row(children: [
        TextButton(onPressed: _busy && valid ? null : () => Navigator.pop(context), child: const LText('common.close')),
        TextButton(onPressed: ready ? _load : null, child: const LText('common.refresh')),
      ]),
    ]);
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.sync,
    builder: (context, _) {
      final valid = _valid;
      final total = _storageRows.fold<num>(0, (sum, row) => sum + (row['bytes'] as num? ?? 0));
      final pendingDirectory = _pendingDeleteDirectory;
      final pendingCount = _storageRows.where((row) => row['role'] == 'pendingDelete').length;
      final timeline = _timelineRows();
      final suggested = _files.where((row) => row['suggested'] == true).map((row) => row['id'] as String).toSet();
      if (suggested.isEmpty) {
        Map<String, dynamic>? oldest;
        for (final row in _files) {
          if (row['deletable'] == true && row['role'] == 'history' && row['time_ms'] is num &&
              (oldest == null || _compareByTime(row, oldest) > 0)) {
            oldest = row;
          }
        }
        if (oldest != null) suggested.add(oldest['id'] as String);
      }
      final android = Theme.of(context).platform == TargetPlatform.android;
      final body = !valid ? const LText('sync.cleanup.changed') : Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (_busy) const LinearProgressIndicator(),
                if (_loaded) Padding(
                  padding: const EdgeInsets.symmetric(vertical: 8),
                  child: LText(_storageRows.any((row) => row['bytes'] == null) ? 'sync.storage.partialTotal' : 'sync.storage.total',
                      args: {'size': _formatBytes(total)}),
                ),
                if (_notice.isNotEmpty) AppNotice(_notice),
                if (pendingCount > 0 && pendingDirectory != null)
                  AppNotice(tr('sync.storage.pendingDeleteNotice', args: {'count': pendingCount, 'directory': pendingDirectory})),
                if (_error.isNotEmpty) AppNotice(_error),
                if (_unverified) AppNotice(tr('sync.storage.unverified')),
                if (_verifyDelete) Padding(
                  padding: const EdgeInsets.symmetric(vertical: 8),
                  child: const LText('sync.storage.verifyDelete'),
                ),
                if (_loaded && _files.isEmpty) const LText('sync.storage.empty'),
                Expanded(child: ListView.builder(
                  itemCount: timeline.length,
                  itemBuilder: (context, index) {
                    final item = timeline[index];
                    if (item case (first: final int first, last: final int last)) {
                      return ListTile(
                        dense: true,
                        contentPadding: const EdgeInsetsDirectional.only(start: 56),
                        title: first == last
                            ? LText('sync.storage.missingVersion', args: {'version': first})
                            : LText('sync.storage.missingVersionRange', args: {'first': first, 'last': last}),
                      );
                    }
                    final row = item as Map<String, dynamic>;
                    final removable = row['deletable'] == true, sequence = row['sequence'];
                    final role = tr('sync.storage.role.${row['role']}');
                    final status = tr(row['move_queued'] == true ? 'sync.storage.waitingToMove'
                        : suggested.contains(row['id']) ? 'sync.storage.suggested'
                        : removable ? 'sync.storage.deletable' : 'sync.storage.kept');
                    final name = (row['name'] as String).split('/').last;
                    final title = sequence is int ? tr('sync.storage.snapshotVersion', args: {
                      'version': sequence, 'role': role,
                    }) : role;
                    if (Theme.of(context).platform == TargetPlatform.android) {
                      return _androidBackupTile(row, title, name, status);
                    }
                    return Row(children: [
                      Expanded(child: CheckboxListTile(
                        controlAffinity: ListTileControlAffinity.leading,
                        value: _selected.contains(row['id']),
                        onChanged: removable && !_busy ? (checked) => _toggleFile(row['id'] as String, checked == true) : null,
                        title: Text(title, style: Theme.of(context).textTheme.titleSmall),
                        subtitle: Text('$name\n${widget.formatTime(row['time_ms'])}  ·  ${_formatBytes(row['bytes'] as num?)}  ·  $status'),
                        isThreeLine: true,
                      )),
                      IconButton(
                        tooltip: tr('sync.storage.copyFileName'),
                        icon: const Icon(Icons.copy_outlined),
                        onPressed: _busy ? null : () => _copyName(name),
                      ),
                      const SizedBox(width: 8),
                    ]);
                  },
                )),
              ],
      );
      if (android) {
        return PopScope(
          canPop: !_busy || !valid,
          child: Dialog(
            insetPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 20),
            child: SizedBox(
              width: double.maxFinite,
              height: MediaQuery.sizeOf(context).height * .9,
              child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(20, 16, 16, 0),
                  child: DefaultTextStyle(
                    style: Theme.of(context).textTheme.titleLarge!,
                    child: const LText('sync.storage.manage'),
                  ),
                ),
                Expanded(child: Padding(
                  padding: const EdgeInsets.fromLTRB(8, 4, 4, 0),
                  child: body,
                )),
                Padding(
                  padding: const EdgeInsets.fromLTRB(12, 4, 12, 12),
                  child: _androidStorageActions(context, valid: valid, suggested: suggested, pendingDirectory: pendingDirectory),
                ),
              ]),
            ),
          ),
        );
      }
      return PopScope(
        canPop: !_busy || !valid,
        child: AlertDialog(
          title: const LText('sync.storage.manage'),
          content: SizedBox(width: 610, height: MediaQuery.sizeOf(context).height * .55, child: body),
          actions: [
            TextButton(onPressed: _busy && valid ? null : () => Navigator.pop(context), child: const LText('common.close')),
            TextButton(onPressed: _busy || !valid ? null : _load, child: const LText('common.refresh')),
            TextButton(onPressed: _busy || !valid || suggested.isEmpty ? null : () {
              setState(() => _selected.addAll(suggested));
            }, child: const LText('sync.storage.selectSuggested')),
            FilledButton(onPressed: _busy || !valid || _selected.isEmpty ? null : _applySelection,
                child: LText(pendingDirectory == null ? 'common.delete' : 'sync.storage.moveToPendingDelete')),
          ],
        ),
      );
    },
  );
}

class _ConflictPasswordDialog extends StatefulWidget {
  const _ConflictPasswordDialog({required this.sync, required this.planId,
    required this.conflictKey, required this.side});

  final WebDavSync sync;
  final String planId, conflictKey, side;

  @override
  State<_ConflictPasswordDialog> createState() => _ConflictPasswordDialogState();
}

class _ConflictPasswordDialogState extends State<_ConflictPasswordDialog> with WidgetsBindingObserver {
  final _masterPassword = TextEditingController();
  Timer? _hideTimer;
  String? _password, _failure, _invalidReason;
  bool _checking = false;

  String? get _previewError {
    if (!widget.sync.unlocked) return 'sync.errors.locked';
    if (widget.sync.preview['plan_id'] != widget.planId) return 'sync.errors.previewExpired';
    return null;
  }

  @override
  void initState() {
    super.initState();
    _invalidReason = _previewError;
    widget.sync.addListener(_syncChanged);
    WidgetsBinding.instance.addObserver(this);
  }

  void _syncChanged() {
    final error = _previewError;
    if (error != null) _invalidate(error);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) _invalidate('sync.conflict.windowInactive');
  }

  void _invalidate(String reason) {
    if (!mounted) return;
    _hideTimer?.cancel();
    _masterPassword.clear();
    setState(() {
      _password = null;
      _invalidReason = reason;
    });
  }

  bool get _current => mounted && _invalidReason == null && _previewError == null &&
      ModalRoute.of(context)?.isCurrent == true;

  Future<void> _verify() async {
    if (!_current || _checking || _masterPassword.text.isEmpty) return;
    final request = <String, dynamic>{'type': 'sync_conflict_password',
      'plan_id': widget.planId, 'key': widget.conflictKey, 'side': widget.side,
      'password': _masterPassword.text};
    _masterPassword.clear();
    setState(() {
      _checking = true;
      _failure = null;
    });
    try {
      final pending = widget.sync._agent(request);
      request.remove('password');
      final reply = await pending;
      if (!_current) return;
      final secret = reply['password'];
      if (secret is! String || secret.isEmpty) {
        setState(() => _failure = tr('sync.conflict.invalidPasswordReply'));
        return;
      }
      setState(() => _password = secret);
      _hideTimer = Timer(const Duration(seconds: 5), () {
        if (mounted) setState(() => _password = null);
      });
    } on AgentException catch (error) {
      if (_current) {
        final message = switch (error.code) {
          'sync_error' => AgentBridge.friendlyMessage(error),
          'agent_not_started' => tr('sync.conflict.agentUnavailable'),
          _ => tr('sync.conflict.agentVerificationFailed'),
        };
        setState(() => _failure = message);
      }
    } catch (_) {
      if (_current) setState(() => _failure = tr('sync.conflict.agentUnavailable'));
    } finally {
      request.remove('password');
      if (mounted) setState(() => _checking = false);
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    widget.sync.removeListener(_syncChanged);
    _hideTimer?.cancel();
    _password = null;
    _masterPassword.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final invalid = _invalidReason ?? _previewError;
    final password = invalid == null && ModalRoute.of(context)?.isCurrent == true ? _password : null;
    return PopScope(
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) _invalidate('sync.conflict.windowInactive');
      },
      child: AlertDialog(
        title: LText('sync.conflict.viewPassword.${widget.side}'),
        scrollable: true,
        content: SizedBox(width: appEditDialogWidth(context), child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (invalid != null) AppNotice(tr(invalid))
            else if (password != null) ...[
              const LText('sync.conflict.passwordVisible'),
              const SizedBox(height: 10),
              Text(password),
            ] else ...[
              const LText('sync.conflict.verifyMasterPassword'),
              const SizedBox(height: 12),
              TextField(
                controller: _masterPassword, enabled: !_checking,
                obscureText: true, autocorrect: false, enableSuggestions: false,
                autofocus: true, onChanged: (_) => setState(() {}),
                onSubmitted: (_) => _verify(),
                decoration: InputDecoration(labelText: tr('sync.conflict.masterPasswordLabel')),
              ),
              if (_failure != null) ...[const SizedBox(height: 8), AppNotice(_failure!)],
              if (_checking) ...[const SizedBox(height: 12), const LinearProgressIndicator()],
            ],
          ],
        )),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const LText('common.close')),
          if (invalid == null && password == null)
            FilledButton(onPressed: _checking || _masterPassword.text.isEmpty ? null : _verify,
                child: const LText('sync.conflict.verifyAndShow')),
        ],
      ),
    );
  }
}

class WebDavSyncPage extends StatelessWidget {
  const WebDavSyncPage({super.key});
  WebDavSync get sync => WebDavSync.instance;
  bool get _uploadingTemplate =>
      sync.busy && sync.progress == 'sync.template.upload';

  static Future<Map<String, dynamic>?> configurationDraft(BuildContext context, {bool bootstrap = false, Map<String, dynamic>? initialSettings}) async {
    final sync = WebDavSync.instance;
    final current = initialSettings ?? (bootstrap ? <String, dynamic>{} : sync.settings);
    final stored = [googleDriveProvider, awsS3Provider, revisionProvider].contains(current['provider']) ? <String, dynamic>{} : current;
    var chosenPolicy = !bootstrap && sync.configured && !sync.usesGoogleDrive && !sync.manualCloud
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
        text: stored['directory']?.toString() ?? defaultSyncDirectory);
    final username = TextEditingController(
        text: stored['username']?.toString() ?? '');
    final password = TextEditingController(text: bootstrap ? stored['password']?.toString() ?? '' : '');
    final dailyHistoryCount = TextEditingController(
        text: ((stored['daily_history_count'] as num?)?.toInt() ?? 5).toString());
    final driveAvailable = GoogleDriveSync.available;
    final services = ['webdav', if (Platform.isMacOS || driveAvailable) googleDriveProvider, awsS3Provider,'dropbox',if(Platform.isMacOS)'cloudkit','onedrive'];
    const webDavDocs = {
      'custom': 'https://datatracker.ietf.org/doc/html/rfc4918',
      'nutstore': 'https://help.jianguoyun.com/?p=2064',
      'nextcloud': 'https://docs.nextcloud.com/server/latest/user_manual/en/files/access_webdav.html',
      'owncloud': 'https://doc.owncloud.com/server/11.1/classic_ui/files/access_webdav.html',
    };
    const nutstoreAddress = 'https://dav.jianguoyun.com/dav/';
    var service = current['provider']==revisionProvider?current['channel'] as String:current['provider'] == awsS3Provider ? awsS3Provider : driveAvailable && current['provider'] == googleDriveProvider ? googleDriveProvider : 'webdav';
    var provider = current['provider']?.toString() ?? 'custom';
    if (!webDavDocs.containsKey(provider)) provider = 'custom';
    var filledNutstoreAddress = false;
    bool selectedGoogleDrive() => service == googleDriveProvider;
    bool selectedS3() => service == awsS3Provider;
    bool selectedRevision()=>service=='dropbox'||service=='cloudkit';
    bool selectedCloud()=>selectedS3()||selectedRevision()||service=='onedrive';
    bool supportsAddressTemplate() => provider == 'nextcloud' || provider == 'owncloud';
    bool switchBlocked() =>
        service!='onedrive' && !bootstrap && sync.configured && service != (sync.usesRevisionCloud?current['channel']:sync.usesS3 ? awsS3Provider : sync.usesGoogleDrive ? googleDriveProvider : 'webdav');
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
                                                          : const ['dropbox','cloudkit','onedrive'].contains(v)?'sync.providers.$v':v == awsS3Provider ? 'sync.providers.s3' : 'sync.providers.webdav',
                                                          style: v == googleDriveProvider && !driveAvailable
                                                            ? TextStyle(color: Theme.of(ctx).disabledColor) : null)))
                                                  .toList(),
                                              onChanged: (value) {
                                                if (value == null || value == service) return;
                                                setLocal(() {
                                                  service = value;
                                                  clearTest();
                                                });
                                                if (selectedGoogleDrive() && switchBlocked()) {
                                                  final drive = GoogleDriveSync.instance;
                                                  drive.recordAuthEvent(drive.nextAuthAttempt(), 'provider_switch',
                                                      'blocked', reason: 'webdav_bound');
                                                }
                                              })),
                                          const SizedBox(height: 18),
                                          if (Platform.isMacOS && !driveAvailable && !selectedCloud())
                                            const AppNotice('sync.googleDrive.buildConfig'),
                                          if (switchBlocked())
                                            AppNotice(tr('sync.configure.disconnectToSwitch'))
                                          else if(selectedRevision()||service=='onedrive') LText('sync.info.$service')
                                          else if (selectedS3())
                                            LText(bootstrap ? 'sync.s3.bootstrapHelp' : 'sync.s3.manual')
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
                      if (!bootstrap && !selectedGoogleDrive() && !selectedCloud() && !switchBlocked()) OutlinedButton.icon(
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
                      if(service=='onedrive') FilledButton(onPressed:()=>oneDriveBackupPage(ctx,fresh:bootstrap),child:const Text('打开独立备份'))
                      else if(selectedRevision() && !switchBlocked()) FilledButton(onPressed:confirmingSave?null:()async{setLocal(()=>confirmingSave=true);try{final v=await revisionConfiguration(ctx,RemoteChannel.values.byName(service),current,bootstrap:bootstrap);if(v!=null&&ctx.mounted&&(bootstrap||sync.unlocked))Navigator.pop(ctx,v);}finally{if(ctx.mounted)setLocal(()=>confirmingSave=false);}},child:const LText('common.continue'))
                      else if (selectedS3() && !switchBlocked())
                        FilledButton(onPressed: confirmingSave ? null : () async {
                          setLocal(() => confirmingSave = true);
                          try {
                            final aws = await awsS3Configuration(ctx, current,bootstrap:bootstrap);
                            if (aws != null && ctx.mounted && (bootstrap || sync.unlocked)) Navigator.pop(ctx, aws);
                          } finally { if (ctx.mounted) setLocal(() => confirmingSave = false); }
                        }, child: const LText('common.continue'))
                      else if (selectedGoogleDrive() && !switchBlocked())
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
    } finally { values['password'] = ''; values.remove('drive_connection'); values.remove('s3_credentials');values.remove('cloud_session'); }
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
                                    for (final value in (sync.canUploadVault
                                        ? ['remote', 'local', 'merge_remote', 'merge'] : ['merge'])) ...[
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
                          child: strategy == null
                              ? const LText('sync.initial.preview')
                              : LText('sync.initial.previewWithStrategy',
                                  args: {'strategy': tr('sync.strategy.$strategy')},
                                  textAlign: TextAlign.center))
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
    if (planId is! String || !sync.canApplyPreview) return;
    if (await requireTouchId(context, reason: 'sync.auth.apply') && context.mounted &&
        sync.preview['plan_id'] == planId && sync.canApplyPreview) {
      await sync.apply(planId, reauthenticate: () =>
          requireTouchId(context, reason: 'sync.auth.apply', confirmAction: false));
      _showSyncResult(context);
    }
  }

  Future<void> _showAllConflicts(BuildContext context) async {
    final planId = sync.preview['plan_id'];
    if (planId is! String) return;
    await showDialog<void>(
      context: context,
      builder: (dialog) => ListenableBuilder(
        listenable: sync,
        builder: (context, _) {
          final active = sync.unlocked && sync.preview['plan_id'] == planId;
          final conflicts = active ? sync.conflicts : <Map<String, dynamic>>[];
          final body = active
              ? ListView.builder(
                  itemCount: conflicts.length,
                  itemBuilder: (context, index) => _conflict(context, conflicts[index]),
                )
              : LText(sync.unlocked ? 'sync.errors.previewExpired' : 'sync.errors.locked');
          if (Theme.of(context).platform == TargetPlatform.android) {
            return Dialog(
              insetPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 20),
              child: SizedBox(
                width: double.maxFinite,
                height: MediaQuery.sizeOf(context).height * .9,
                child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                  Padding(
                    padding: const EdgeInsets.fromLTRB(20, 16, 16, 0),
                    child: DefaultTextStyle(
                      style: Theme.of(context).textTheme.titleLarge!,
                      child: const LText('sync.diff.allConflicts'),
                    ),
                  ),
                  Expanded(child: Padding(
                    padding: const EdgeInsets.fromLTRB(12, 4, 12, 0),
                    child: body,
                  )),
                  Align(
                    alignment: Alignment.centerRight,
                    child: Padding(
                      padding: const EdgeInsets.fromLTRB(12, 4, 12, 8),
                      child: TextButton(
                        onPressed: () => Navigator.pop(dialog),
                        child: const LText('common.close'),
                      ),
                    ),
                  ),
                ]),
              ),
            );
          }
          return AlertDialog(
            title: const LText('sync.diff.allConflicts'),
            content: active
                ? SizedBox(
                    width: 680,
                    height: MediaQuery.sizeOf(context).height * .6,
                    child: body,
                  )
                : body,
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(dialog),
                child: const LText('common.close'),
              ),
            ],
          );
        },
      ),
    );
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
    if (sync.manualCloud && sync.status['pending_upload'] == true &&
        sync.status['location'] == sync.settings['location']) {
      if (context.mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content:Text(tr('sync.s3.confirmPending'))));
      return;
    }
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

  Widget _syncActionSections(BuildContext context) {
    final sections = <(String, List<Widget>)>[
      if (sync.connected)
        (
          'sync.actions.groupSync',
          [
            if (sync.vaultDownload && !sync.manualCloud)
              OutlinedButton.icon(
                icon:const Icon(Icons.fact_check_outlined),
                onPressed:sync.busy || sync.scopesChanged ? null : sync.checkVersionOnly,
                label:const LText('sync.versionCheck.action'),
              ),
            if (sync.vaultDownload && !sync.manualCloud)
              OutlinedButton(
                onPressed: sync.busy || sync.scopesChanged ? null : sync.checkCompatibility,
                child: const LText('sync.compatibility.check'),
              ),
            if (sync.vaultDownload)
              OutlinedButton(
                onPressed: sync.busy || sync.scopesChanged || sync.needsPassword || sync.status['password_state'] == 'pending_publish'
                    ? null
                    : () => sync.interact(() => _initial(context)),
                child: const LText('sync.actions.reconnect'),
              ),
            if (!sync.manualCloud) OutlinedButton(
              onPressed: sync.busy || sync.scopesChanged ? null : () => sync.interact(() => _toggle(context)),
              child: LText(sync.settings['automatic'] == true ? 'sync.actions.pause' : 'sync.actions.resume'),
            ),
          ],
        ),
      if (sync.configured && !sync.manualCloud)
        (
          'sync.actions.groupStorage',
          [
            OutlinedButton(
              onPressed: sync.busy ? null : () => sync.interact(() => _manageRemoteStorage(context)),
              child: const LText('sync.storage.manage'),
            ),
            OutlinedButton(
              onPressed: sync.busy ? null : () => sync.interact(() => _editStorageLimit(context)),
              child: const LText('sync.storage.limit'),
            ),
          ],
        ),
      if (sync.configured)
        (
          'sync.actions.groupConnection',
          [
            TextButton(
              onPressed: sync.busy || sync.scopesChanged ? null : () => sync.interact(() => _configure(context)),
              child: const LText('sync.actions.configure'),
            ),
            TextButton(
              onPressed: sync.busy || sync.scopesChanged ? null : () => sync.interact(() => _disconnect(context)),
              child: const LText('sync.actions.disconnect'),
            ),
          ],
        ),
    ];
    if (sections.isEmpty) return const SizedBox.shrink();
    Widget section((String, List<Widget>) item) => DecoratedBox(
          decoration: BoxDecoration(
            color: AppColors.background,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: AppColors.border),
          ),
          child: Padding(
            padding: const EdgeInsets.fromLTRB(12, 10, 12, 12),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              LText(item.$1, style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: AppColors.muted)),
              const SizedBox(height: 8),
              Wrap(spacing: 8, runSpacing: 8, children: item.$2),
            ]),
          ),
        );
    return LayoutBuilder(builder: (context, constraints) {
      final sideBySide = constraints.maxWidth >= 760 && sections.length > 1;
      if (!sideBySide) {
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          for (var i = 0; i < sections.length; i++) ...[
            if (i > 0) const SizedBox(height: 12),
            section(sections[i]),
          ],
        ]);
      }
      return Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        for (var i = 0; i < sections.length; i++) ...[
          if (i > 0) const SizedBox(width: 12),
          Expanded(child: section(sections[i])),
        ],
      ]);
    });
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

  String? _passwordCompareKey(Object? value) => switch (value) {
        'same' => 'sync.conflict.passwordSame',
        'different' => 'sync.conflict.passwordDifferent',
        'local_only' => 'sync.conflict.passwordLocalOnly',
        'remote_only' => 'sync.conflict.passwordRemoteOnly',
        _ => null,
      };

  String _caption(String key) {
    final marked = tr(key, args: {'time': '\u0001'});
    return marked.split('\u0001').first.replaceFirst(RegExp(r'[：:]\s*$'), '');
  }

  Widget _narrowFact(BuildContext context, String label, String value) => Padding(
        padding: const EdgeInsets.only(top: 8),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(label, style: TextStyle(fontSize: 12, color: AppColors.muted, height: 1.2)),
          const SizedBox(height: 2),
          Text(value, style: Theme.of(context).textTheme.bodyMedium),
        ]),
      );

  Widget _side(BuildContext context, Map<String, dynamic> conflict, String side, {required bool narrow}) {
    final info = Map<String, dynamic>.from(conflict[side] as Map);
    final selected = sync.decisions[conflict['key']] == side;
    final account = info['username']?.toString().trim() ?? '';
    final partition = info['partition_name']?.toString() ?? '';
    final planId = sync.preview['plan_id'];
    return Material(
      color: selected ? AppColors.primary.withValues(alpha: .08) : AppColors.background,
      borderRadius: BorderRadius.circular(12),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      InkWell(
        borderRadius: BorderRadius.circular(12),
        onTap: sync.busy ? null : () => sync.choose(conflict['key'] as String, side),
        child: Padding(
          padding: EdgeInsets.all(narrow ? 12 : 16),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              Icon(selected ? Icons.radio_button_checked : Icons.radio_button_off,
                  size: 18, color: selected ? AppColors.primary : AppColors.muted),
              const SizedBox(width: 8),
              Expanded(child: LText('sync.side.$side')),
            ]),
            const SizedBox(height: 12),
            if (info['deleted'] == true)
              const LText('sync.conflict.deleted')
            else
              Text(info['title']?.toString() ?? tr('sync.conflict.untitled'),
                  style: const TextStyle(fontWeight: FontWeight.w600)),
            if (narrow) ...[
              if (account.isNotEmpty && account != info['title'])
                _narrowFact(context, tr('common.account'), account),
              if (partition.isNotEmpty) _narrowFact(context, tr('partitions.label'), partition),
              _narrowFact(context, _caption('sync.conflict.created'), _time(info['created_at_ms'])),
              _narrowFact(context, _caption('sync.conflict.modified'), _time(info['updated_at_ms'])),
            ] else ...[
              const SizedBox(height: 8),
              if (account.isNotEmpty && account != info['title'])
                Text('${tr('common.account')}：$account'),
              if (partition.isNotEmpty)
                Text('${tr('partitions.label')}：$partition'),
              LText('sync.conflict.created', args: {'time': _time(info['created_at_ms'])}),
              const SizedBox(height: 6),
              LText('sync.conflict.modified', args: {'time': _time(info['updated_at_ms'])}),
            ],
          ]),
        ),
      ),
      if (conflict['${side}_has_password'] == true && planId is String)
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: Padding(
            padding: const EdgeInsets.fromLTRB(12, 0, 12, 8),
            child: TextButton.icon(
              onPressed: !sync.unlocked || sync.busy ? null : () => showDialog<void>(
                context: context,
                barrierDismissible: false,
                builder: (_) => _ConflictPasswordDialog(
                  sync: sync, planId: planId, conflictKey: conflict['key'] as String, side: side,
                ),
              ),
              icon: const Icon(Icons.visibility_outlined, size: 18),
              label: LText('sync.conflict.viewPassword.$side'),
            ),
          ),
        ),
      ]),
    );
  }

  Widget _conflict(BuildContext context, Map<String, dynamic> conflict) {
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
          if (_passwordCompareKey(conflict['password_compare']) case final key?) ...[
            const SizedBox(height: 8),
            LText(key, style: TextStyle(
              color: conflict['password_compare'] == 'same' ? AppColors.green : AppColors.primary,
              fontWeight: FontWeight.w600,
            )),
          ],
          const SizedBox(height: 8),
          if (seconds != null)
            LText('sync.conflict.timeDifference', args: {
              'days': seconds ~/ 86400,
              'hours': seconds % 86400 ~/ 3600,
              'minutes': seconds % 3600 ~/ 60,
              'seconds': seconds % 60
            }),
          const SizedBox(height: 14),
          LayoutBuilder(builder: (context, constraints) {
            final narrow = constraints.maxWidth < 640;
            final localSide = _side(context, conflict, 'local', narrow: narrow);
            final remoteSide = _side(context, conflict, 'remote', narrow: narrow);
            if (narrow) {
              return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                localSide,
                const SizedBox(height: 8),
                remoteSide,
              ]);
            }
            return Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Expanded(child: localSide),
              const SizedBox(width: 12),
              Expanded(child: remoteSide),
            ]);
          }),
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
                    if (change['discarded_bitwarden_rules'] != null)
                      LText('sync.diff.bitwardenDiscard', args: {'count': change['discarded_bitwarden_rules']}),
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
      builder: (context, _) {
        final unresolved = sync.unresolvedConflicts;
        final nextConflict = unresolved.firstOrNull;
        return ListView(
              padding: const EdgeInsets.fromLTRB(24, 6, 24, 24),
              children: [
                AppPanel(
                    title: tr(sync.usesRevisionCloud?'sync.providers.${sync.settings['channel']}':sync.usesS3 ? 'sync.s3.title' : sync.usesGoogleDrive ? 'sync.providers.googleDrive' : 'sync.title'),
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
                          if (sync.hasPreview) ...[
                            AppNotice(unresolved.isEmpty ? tr('sync.result.needsReview')
                                : tr('sync.diff.actionRequired', args: {'count': unresolved.length}), icon: Icons.compare_arrows),
                            if ((sync.preview['bitwarden_cleanup_count'] ?? 0) != 0)
                              AppNotice(tr('sync.preview.bitwardenDiscard', args: {
                                'count': sync.preview['bitwarden_cleanup_count'],
                              })),
                            Wrap(spacing: 12, runSpacing: 8, children: [
                              if(Platform.isMacOS && !sync.manualCloud) OutlinedButton(
                                onPressed: !sync.canApplyPreview ? null : () => sync.interact(() async {
                                  final id=sync.preview['plan_id'];
                                  if(id is String && await requireTouchId(context,reason:'sync.auth.apply') &&
                                      context.mounted && sync.preview['plan_id']==id && sync.canApplyPreview) {
                                    await sync.backupForPreview(id); if(context.mounted)_showSyncResult(context);
                                  }
                                }),child:const LText('sync.prewrite.action')),
                              FilledButton(onPressed: sync.canApplyPreview ? () => sync.interact(() => _apply(context)) : null,
                                  child: sync.preview['initial'] == true
                                      ? LText('sync.actions.applyWithStrategy',
                                          args: {'strategy': tr('sync.strategy.${sync.preview['strategy']}')},
                                          textAlign: TextAlign.center)
                                      : const LText('sync.actions.apply')),
                              if (sync.conflicts.isNotEmpty)
                                OutlinedButton(onPressed: () => _showAllConflicts(context),
                                    child: const LText('sync.diff.allConflicts')),
                              TextButton(onPressed: sync.busy ? null : sync.cancelPreview,
                                  child: const LText('sync.actions.cancelPreview')),
                            ]),
                            if (nextConflict != null) _conflict(context, nextConflict),
                            const SizedBox(height: 16),
                          ] else if (sync._remoteChangedWhileLocked != null) ...[
                            AppNotice(tr('sync.status.remoteChangedWhileLocked')),
                            const SizedBox(height: 16),
                          ],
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
                          if (sync.versionCheckResult.isNotEmpty) ...[
                            AppNotice(sync.versionCheckResult), const SizedBox(height:16),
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
                          LText(sync.configured && !sync.vaultDownload ? 'sync.scope.settingsOnly' : sync.connected
                              ? (sync.settings['automatic'] == true
                                  ? 'sync.status.automatic'
                                  : sync.manualCloud ? 'sync.s3.status' : 'sync.status.paused')
                              : 'sync.status.notConnected',
                              style: Theme.of(context).textTheme.titleSmall),
                          if (sync.configured) ...[
                            const SizedBox(height: 4),
                            LText('sync.status.lastSuccess', args: {
                              'time': _time(sync.status['last_synced_ms'])
                            }, style: Theme.of(context).textTheme.bodySmall),
                          ],
                          if (sync.lastResult.isNotEmpty) ...[
                            const SizedBox(height: 4),
                            Text(sync.lastResult, style: Theme.of(context).textTheme.bodySmall),
                          ],
                          if (sync.writesPaused && !sync._usesNutstoreWebDav) ...[
                            const SizedBox(height: 12),
                            AppNotice(tr(sync.settings['write_pause_reason'] == 'sync.errors.probeJournal'
                                ? 'sync.status.writeJournalUnavailable' : 'sync.status.writesPaused')),
                            Align(alignment: Alignment.centerLeft, child: OutlinedButton(
                              onPressed: !sync.unlocked || sync.busy ? null : () => sync.interact(() => _configure(context)),
                              child: const LText('sync.actions.retestWrites'),
                            )),
                          ],
                          if (sync._usesNutstoreWebDav) ...[
                            if (sync.lockJournalBlocked || !sync.nutstoreLockEnabled) ...[
                              const SizedBox(height: 12),
                              AppNotice(tr(sync.lockJournalBlocked ? 'sync.lock.journal' : 'sync.lock.enableHelp')),
                            ],
                            if (!sync.lockJournalBlocked) ...[
                              const SizedBox(height: 8),
                              Align(alignment: Alignment.centerLeft, child: OutlinedButton(
                                onPressed: !sync.unlocked || sync.busy ? null
                                    : () => sync.setNutstoreLockEnabled(!sync.nutstoreLockEnabled),
                                child: LText(sync.nutstoreLockEnabled ? 'sync.lock.disable' : 'sync.lock.enable'),
                              )),
                            ],
                            if (sync.settings['has_pending_moves'] == true) AppNotice(tr('sync.lock.movesPaused')),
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
                            if (!sync.anyDownload) ...[
                              const SizedBox(height: 8),
                              const LText('sync.scope.none'),
                            ],
                            if (!sync.writesPaused && sync.status['local_changes_retained'] == true) ...[
                              const SizedBox(height: 8),
                              const LText('sync.scope.retained'),
                            ],
                            if (!sync.connected && sync.vaultDownload) ...[
                              const SizedBox(height: 8),
                              const LText('sync.status.joinHelp'),
                            ],
                            if (sync.status['pending_upload'] == true ||
                                (sync.writesPaused && sync.status['local_changes_retained'] == true)) ...[
                              const SizedBox(height: 8),
                              LText(sync.writesPaused ? 'sync.status.pendingWritesPaused' : 'sync.status.pending'),
                            ],
                          ],
                          if (sync.unlocked || (sync.connected && sync.status['generation'] != null)) ...[
                            const SizedBox(height: 8),
                            Wrap(spacing: 16, runSpacing: 4, children: [
                              if (sync.unlocked)
                                LText('sync.host.local', args: {'name': sync.status['sync_host_name'] ?? ''},
                                    style: Theme.of(context).textTheme.bodySmall),
                              if (sync.connected && sync.status['generation'] != null)
                                LText('sync.host.remote', args: {'name':
                                  (sync.status['remote_host_name']?.toString() ?? '').isEmpty
                                    ? tr('sync.host.unknown') : sync.status['remote_host_name']},
                                    style: Theme.of(context).textTheme.bodySmall),
                            ]),
                          ],
                          const SizedBox(height: 20),
                          _syncActionSections(context),
                        ])),
                if (sync.unlocked && sync.configured && !sync.usesGoogleDrive && !sync.manualCloud) ...[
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
                      else if (sync.manualCloud) const LText('sync.s3.manual')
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
                        else if(sync.usesRevisionCloud) const LText('sync.cloud.retention')
                        else if (sync.usesS3) const LText('sync.s3.retention')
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
                            if (sync.preview['lineage_confirmation_required'] == true) ...[
                              const SizedBox(height: 12),
                              AppNotice(tr('sync.preview.lineageConfirmation', args: {
                                'local': sync.preview['local_sequence'] ?? '—',
                                'remote': sync.preview['remote_sequence'] ?? '—',
                              })),
                            ],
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
                            if (sync.preview['remote_credentials_changed'] == true) ...[
                              const SizedBox(height: 12),
                              AppNotice(tr('sync.strategy.remoteCredentialsChanged')),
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
                            _diffTable(context),
                            for (final conflict in sync.conflicts.where((conflict) =>
                                conflict['key'] != nextConflict?['key'] &&
                                (sync.preview['changes'] as List? ?? []).any((row) => row['key'] == conflict['key'])))
                              _conflict(context, conflict),
                          ]))
                ],
                SyncMonitorPanel(sync.monitor),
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
                              LText(sync.backupKind=='restore_point'?'sync.backup.nativePoint':'sync.backup.local'),
                              const SizedBox(height: 8),
                              SelectableText(sync.backupPath),
                              if (sync.backupUsage case final usage?) ...[
                                LText(sync.backupKind=='restore_point'?'sync.backup.pointUsage':'sync.backup.usage', args: {
                                  'count': usage['count'],
                                  'mib': ((usage['bytes'] as num) / (1024 * 1024)).toStringAsFixed(1),
                                }),
                              ],
                              if (sync.backupUsage == null || sync.backupUsage?['cleanup_pending'] == true)
                                const LText('sync.backup.cleanupPending')
                            ],
                            if (sync.remoteBackupPath.isNotEmpty) ...[
                              const SizedBox(height: 12),
                              const LText('sync.backup.remote'),
                              const SizedBox(height: 8),
                              SelectableText(sync.remoteBackupPath)
                            ],
                          ]))
                ],
              ]);
      });
}
