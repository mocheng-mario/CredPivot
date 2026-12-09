import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'app_ui.dart';
import 'google_drive_sync.dart';
import 'sync_scopes.dart' show defaultSyncDirectory;
import 'touch_id_gate.dart';

Future<Map<String, dynamic>?> googleDriveConfiguration(
    BuildContext context, Map<String, dynamic> stored, {required bool bootstrap}) {
  return showDialog<Map<String, dynamic>>(context: context, barrierDismissible: false,
      builder: (_) => _GoogleDriveSetup(stored: stored, bootstrap: bootstrap));
}

class _GoogleDriveSetup extends StatefulWidget {
  const _GoogleDriveSetup({required this.stored, required this.bootstrap});

  final Map<String, dynamic> stored;
  final bool bootstrap;

  @override
  State<_GoogleDriveSetup> createState() => _GoogleDriveSetupState();
}

class _GoogleDriveSetupState extends State<_GoogleDriveSetup> {
  final drive = GoogleDriveSync.instance;
  GoogleDriveConnection? connection;
  List<Map<String, dynamic>> folders = [];
  String? selected;
  String error = '';
  bool busy = false;
  int? _authAttempt;
  GoogleDriveProbeResult? probeResult;

  bool get editing => !widget.bootstrap && widget.stored['provider'] == googleDriveProvider;

  bool get _hasSavedDriveAuth {
    final stored = widget.stored;
    return stored['provider'] == googleDriveProvider &&
        stored['location'] is String &&
        stored['account_id'] is String &&
        stored['account_email'] is String;
  }

  @override
  void initState() {
    super.initState();
    if (!_hasSavedDriveAuth) return;
    busy = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _restore();
    });
  }

  Future<void> _restore() async {
    setState(() {
      busy = true;
      error = '';
      connection = null;
      folders = [];
      selected = null;
      probeResult = null;
    });
    try {
      final session = await drive.resumeAuthorization(widget.stored);
      _authAttempt = session.authAttempt;
      await _acceptSession(session, session.authAttempt);
    } catch (problem) {
      final attempt = _authAttempt;
      if (attempt != null) drive.recordAuthFailure(attempt, 'setup', problem);
      if (mounted) setState(() => error = _message(problem));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> authorize() async {
    final attempt = drive.nextAuthAttempt();
    _authAttempt = attempt;
    setState(() {
      busy = true;
      error = '';
      connection = null;
      folders = [];
      selected = null;
      probeResult = null;
    });
    try {
      final session = await drive.authorize(attempt: attempt, email: widget.stored['account_email'] as String?);
      await _acceptSession(session, attempt);
    } catch (problem) {
      drive.recordAuthFailure(attempt, 'setup', problem);
      if (mounted) setState(() => error = _message(problem));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> _acceptSession(GoogleDriveConnection session, int attempt) async {
    if (editing && session.accountId != widget.stored['account_id']) {
      throw GoogleDriveSync.error('sync.googleDrive.accountMismatch');
    }
    final choices = await drive.folders(session);
    final matching = choices.where((value) => value['location'] == widget.stored['location']).firstOrNull;
    if (editing && matching == null) {
      throw GoogleDriveSync.error('sync.googleDrive.folderMissing');
    }
    if (!mounted) {
      drive.recordAuthEvent(attempt, 'setup', 'cancelled', reason: 'dialog_closed');
      return;
    }
    setState(() {
      connection = session;
      folders = choices;
      if (editing) {
        selected = matching?['folder_id'] as String?;
      } else {
        final defaults = kDebugMode
            ? folders.where((folder) => folder['label'] == defaultSyncDirectory).toList()
            : folders;
        selected = defaults.length == 1 ? defaults.single['folder_id'] as String : null;
      }
    });
    drive.recordAuthEvent(attempt, 'setup', 'ok');
  }

  String _message(Object problem) => problem is PlatformException
      ? problem.message ?? tr(problem.code)
      : tr('sync.errors.operation');

  String _folderLabel(Map<String, dynamic> folder) {
    final id = folder['folder_id'] as String;
    final suffix = id.length > 8 ? id.substring(id.length - 8) : id;
    return "${folder['label']} · $suffix";
  }

  Future<void> testPublication() async {
    final session = connection;
    if (session == null || busy) return;
    setState(() { busy = true; error = ''; probeResult = null; });
    try {
      final result = await drive.checkPublication(session);
      if (mounted) setState(() => probeResult = result);
    } catch (problem) {
      if (mounted) setState(() => error = _message(problem));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> finish({required bool create}) async {
    final session = connection;
    if (session == null || (!create && selected == null)) return;
    setState(() { busy = true; error = ''; });
    try {
      // 探测走网络，放在敏感操作确认之前，避免耗尽保存连接的一次性授权。
      if (!widget.bootstrap && !drive.hasPublicationCheck(session)) {
        setState(() => probeResult = null);
        final result = await drive.checkPublication(session);
        if (mounted) setState(() => probeResult = result);
      }
      if (!mounted) return;
      final folder = create
          ? await drive.createFolder(session, defaultSyncDirectory)
          : folders.firstWhere((value) => value['folder_id'] == selected);
      if (!mounted) return;
      if (!widget.bootstrap && !await requireTouchId(context, reason: 'sync.auth.configure')) {
        drive.recordAuthEvent(session.authAttempt, 'setup', 'cancelled', reason: 'user_cancelled');
        return;
      }
      if (mounted) Navigator.pop(context, {
        ...folder,
        if (editing) 'automatic': widget.stored['automatic'],
        if (editing) 'interval_seconds': widget.stored['interval_seconds'],
        'drive_connection': session,
      });
    } catch (problem) {
      drive.recordAuthFailure(session.authAttempt, 'setup', problem);
      if (mounted) setState(() => error = _message(problem));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !busy,
    child: AppEditDialog(
      title: const LText('sync.providers.googleDrive'),
      content: SizedBox(
        width: appEditDialogWidth(context),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const LText('sync.googleDrive.permission'),
              if (!GoogleDriveSync.available) AppNotice(tr('sync.googleDrive.buildConfig')),
              if (busy) ...[const SizedBox(height: 12), const LinearProgressIndicator()],
              if (error.isNotEmpty) ...[const SizedBox(height: 12), AppNotice(error)],
              if (probeResult case final GoogleDriveProbeResult result) ...[
                const SizedBox(height: 12),
                AppNotice(tr(switch (result) {
                  GoogleDriveProbeResult.reuseRejected => 'sync.googleDrive.probeReuseRejected',
                  GoogleDriveProbeResult.reuseAllowed => 'sync.googleDrive.probeReuseAllowed',
                  GoogleDriveProbeResult.inconclusive => 'sync.googleDrive.probeInconclusive',
                })),
              ],
              if (connection != null) ...[
                const SizedBox(height: 12),
                Text(connection!.email),
                if (folders.isEmpty) ...[
                  const SizedBox(height: 12),
                  const LText('sync.googleDrive.noFolders'),
                ],
                if (folders.isNotEmpty && !editing) ...[
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    initialValue: selected,
                    isExpanded: true,
                    decoration: InputDecoration(labelText: tr('sync.googleDrive.folder')),
                    items: folders.map((folder) =>
                      DropdownMenuItem(value: folder['folder_id'] as String,
                        child: Text(_folderLabel(folder), overflow: TextOverflow.ellipsis))).toList(),
                    onChanged: busy ? null : (value) => setState(() => selected = value),
                  ),
                ],
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () {
            if (busy) {
              final attempt = _authAttempt;
              if (attempt != null) drive.recordAuthEvent(attempt, 'setup', 'cancelled', reason: 'user_cancelled');
              drive.cancel();
            }
            Navigator.pop(context);
          },
          child: const LText('common.cancel'),
        ),
        if (connection == null || !editing)
          OutlinedButton(
            onPressed: busy || !GoogleDriveSync.available ? null : authorize,
            child: const LText('sync.googleDrive.authorize'),
          ),
        if (!widget.bootstrap && connection != null)
          OutlinedButton(
            onPressed: busy ? null : testPublication,
            child: const LText('sync.googleDrive.probeAction'),
          ),
        if (!widget.bootstrap && !editing && connection != null)
          OutlinedButton(
            onPressed: busy ? null : () => finish(create: true),
            child: const LText('sync.googleDrive.create'),
          ),
        if (selected != null)
          FilledButton(
            onPressed: busy ? null : () => finish(create: false),
            child: LText(widget.bootstrap ? 'common.continue' : 'common.save'),
          ),
      ],
    ),
  );
}
