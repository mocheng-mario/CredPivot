import 'dart:convert';
import 'dart:io';

import 'package:credpivot_macos/google_drive_sync.dart';
import 'package:credpivot_macos/sync_ciphertext.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _channel = MethodChannel('credpivot/agent');
const _folderType = 'application/vnd.google-apps.folder';

class _DriveFixture {
  _DriveFixture(this.root, {this.legacy = false});
  final Directory root;
  final bool legacy;
  final files = <String, File>{};
  final httpCalls = <Map<String, dynamic>>[];
  final agentCalls = <Map<String, dynamic>>[];
  final payload = Uint8List.fromList(utf8.encode('OVB1 synthetic Drive ciphertext'));
  final config = <String, dynamic>{
    'folder_id': 'folder', 'root_id': 'root', 'location': 'fixture-location',
    'account_id': 'fixture-owner', 'account_email': 'fixture@example.invalid',
    'label': 'Fixture', 'automatic': false, 'interval_seconds': 300,
  };
  final session = GoogleDriveConnection('fixture-access', DateTime.now().add(const Duration(hours: 1)),
      authAttempt: 1, refreshToken: 'fixture-refresh')
    ..accountId = 'fixture-owner'
    ..email = 'fixture@example.invalid';
  var fresh = true, hasVersion = true, serial = 0, released = 0;
  String downloadFailure = '', uploadFailure = '';
  Map<String, dynamic>? committed;

  String get digest => sha256.convert(payload).toString();
  Map<String, dynamic> get head => {
    'format': 'credpivot-sync', 'version': 1, 'revision': 'revision-a', 'parent': null,
    'vault_id': 'fixture-vault', 'snapshot': 'snapshots/credpivot_fixture.ovb',
    'sha256': digest, 'mac': 'a' * 64,
    if (!legacy) 'lineage': {'sequence': 1},
  };
  Map<String, dynamic> get version => {
    'format': legacy ? 'credpivot-drive-v1' : 'credpivot-commit-v1',
    'folder_id': 'folder', 'root_id': 'root', 'sequence': 1, 'previous_id': null,
    'next_id': 'next', 'snapshot_id': 'snapshot', 'head': head,
    if (!legacy) ...{'metadata_id': 'metadata', 'previous_commit_bytes': 0},
  };

  Map<String, dynamic> reply(Object? body, {int status = 200}) => {
    'status': status, 'body': body == null ? Uint8List(0) : Uint8List.fromList(utf8.encode(jsonEncode(body))),
  };

  Future<dynamic> native(MethodCall call) async {
    if (call.method == 'googleDriveCancelTransfers' || call.method == 'googleDriveWriteToken') return null;
    if (call.method == 'googleDriveSha256') return sha256.convert(call.arguments as Uint8List).toString();
    if (call.method == 'agentRequest') {
      final request = Map<String, dynamic>.from(jsonDecode(call.arguments as String) as Map);
      agentCalls.add(request);
      final Map<String, dynamic> result;
      switch (request['type']) {
        case 'status':
          result = {'vault_exists': !fresh, 'unlocked': !fresh, 'vault_lock_generation': 7};
          break;
        case 'sync_ciphertext_begin':
          expect(request.containsKey('generation'), false);
          expect(request['empty'], fresh);
          final id = 'ticket-${++serial}';
          final file = await File('${root.path}/$id.ovb').create();
          files[id] = file;
          result = {'file': {'id': id, 'generation': 7}, 'path': file.path, 'bytes': 0};
          break;
        case 'sync_ciphertext_read':
          final data = await files[(request['file'] as Map)['id']]!.readAsBytes();
          final offset = request['offset'] as int, length = request['length'] as int;
          expect(data.length, request['expected_bytes']);
          result = {'bytes': base64Encode(data.sublist(offset, offset + length))};
          break;
        case 'sync_ciphertext_inspect':
          final file = files[(request['file'] as Map)['id']]!;
          final data = await file.readAsBytes();
          result = {'file': request['file'], 'path': file.path, 'bytes': data.length,
            'sha256': sha256.convert(data).toString()};
          break;
        case 'sync_ciphertext_end':
          final file = files.remove((request['file'] as Map)['id']);
          if (file != null) { await file.delete(); released++; }
          result = {'released': true};
          break;
        case 'sync_publish_authorize':
          result = {'authorized': true, 'preserve_previous': false};
          break;
        case 'sync_google_drive_configure':
        case 'diagnostic_google_drive_auth':
        case 'sync_compatibility_access':
          result = {};
          break;
        default:
          throw StateError('unexpected Agent operation: ${request['type']}');
      }
      return jsonEncode({'type': 'ok', 'payload': result});
    }
    expect(call.method, 'googleDriveRequest');
    final args = Map<String, dynamic>.from(call.arguments as Map);
    httpCalls.add(args);
    final uri = Uri.parse(args['url'] as String), method = args['method'];
    expect(uri.host, 'www.googleapis.com');
    expect((args['headers'] as Map)['authorization'], 'Bearer fixture-access');
    if (method == 'GET') {
      if (uri.path == '/drive/v3/about') {
        expect(uri.queryParameters['fields'], 'storageQuota(limit,usage)');
        return reply({'storageQuota': {'limit': '1073741824', 'usage': '0'}});
      }
      if (uri.path == '/drive/v3/files') return reply({'files': []});
      if (uri.path == '/drive/v3/files/generateIds') return reply({'ids': ['snapshot', 'next']});
      if (uri.path == '/drive/v3/files/folder') {
        return reply({'id': 'folder', 'mimeType': _folderType, 'trashed': false,
          'appProperties': {'credpivot': legacy ? 'vault-v1' : 'vault-v2', 'root': 'root',
            if (!legacy) ...{'commits': 'commits', 'backups': 'backups'}}});
      }
      if (uri.path == '/drive/v3/files/next') return reply(null, status: 404);
      if (uri.path == '/drive/v3/files/root') {
        if (committed == null && !hasVersion) return reply(null, status: 404);
        if (uri.queryParameters['alt'] == 'media') return reply(committed ?? version);
        return reply({'id': 'root', 'parents': ['folder'], 'ownedByMe': true, 'trashed': false,
          'mimeType': 'application/json',
          'name': legacy ? 'version-0000000000000001-revision-a.json' : 'vault.json',
          'appProperties': {'credpivot': legacy ? 'version-v1' : 'commit-v1'}});
      }
      if (uri.path == '/drive/v3/files/snapshot') {
        expect(uri.queryParameters['alt'], 'media');
        final ticket = args['output_file'];
        expect(ticket, isA<Map>());
        final file = files[(ticket as Map)['id']]!;
        await file.writeAsBytes(payload);
        if (downloadFailure == 'native') throw PlatformException(code: 'sync.errors.network');
        if (downloadFailure == 'cancel') GoogleDriveSync.instance.cancel();
        return {...reply(null), 'sha256': downloadFailure == 'digest' ? '0' * 64 : digest,
          'bytes': payload.length};
      }
    }
    if (method == 'POST' && uri.path == '/upload/drive/v3/files') {
      if (uri.queryParameters['uploadType'] == 'resumable') {
        expect((args['headers'] as Map)['x-upload-content-length'], '${payload.length}');
        return {...reply(null), 'location': uploadFailure == 'destination'
            ? 'https://fixture.invalid/upload?upload_id=fixture'
            : 'https://www.googleapis.com/upload/drive/v3/files?upload_id=fixture'};
      }
      expect(uri.queryParameters['uploadType'], 'multipart');
      final text = utf8.decode(args['body'] as Uint8List);
      final part = RegExp(r'Content-Type: application/json\r\n\r\n(.*?)\r\n--', dotAll: true).firstMatch(text);
      expect(part, isNotNull);
      committed = Map<String, dynamic>.from(jsonDecode(part!.group(1)!) as Map);
      return reply({'id': 'root'});
    }
    if (method == 'PUT' && uri.path == '/upload/drive/v3/files') {
      expect(args.containsKey('body'), isFalse);
      expect(uri.queryParameters['upload_id'], 'fixture');
      final ticket = args['body_file'] as Map;
      expect(await files[ticket['id']]!.readAsBytes(), payload);
      return reply({'id': 'snapshot', 'sha256Checksum': uploadFailure == 'digest' ? '0' * 64 : digest});
    }
    throw StateError('unexpected synthetic Drive request: $method ${uri.path}');
  }

  Future<void> connect() async {
    fresh = false;
    await GoogleDriveSync.instance.invoke('webdavSave', {}, {...config, 'drive_connection': session});
  }

  Future<Map<String, dynamic>> bootstrap([Map<String, dynamic> args = const {}]) =>
      GoogleDriveSync.instance.invoke('webdavBootstrapRead', {}, {...config, 'drive_connection': session, ...args});
}

Matcher _error(String code) => throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  group('Google Drive file-channel orchestration', () {
    late Directory root;
    Future<_DriveFixture> fixture({bool legacy = false}) async {
      final f = _DriveFixture(root, legacy: legacy);
      messenger.setMockMethodCallHandler(_channel, f.native);
      return f;
    }
    setUp(() async {
      root = await Directory.systemTemp.createTemp('credpivot-drive-file-test-');
      GoogleDriveSync.instance.cancel();
    });
    tearDown(() async {
      GoogleDriveSync.instance.cancel();
      messenger.setMockMethodCallHandler(_channel, null);
      await root.delete(recursive: true);
    });

    for (final legacy in [false, true]) {
      test('bootstrap hands off a file without a Base64 snapshot, legacy=$legacy', () async {
        // 走公开读取入口与真实临时文件；只替换原生边界，不访问真实账户或钥匙串。
        final f = await fixture(legacy: legacy);
        final result = await f.bootstrap();
        expect(result.containsKey('remote_ovb'), isFalse);
        expect(result['head'], f.head);
        expect(result['remote_bytes'], f.payload.length);
        expect(f.files, hasLength(1));
        expect(await f.files[(result['remote_file'] as Map)['id']]!.readAsBytes(), f.payload);
        expect(f.released, 0, reason: 'Ownership is handed to the caller, not released early.');
        await SyncCiphertext.release(result['remote_file']);
        expect(f.files, isEmpty);
        expect(f.released, 1);
      });
    }
    for (final problem in ['digest', 'native', 'cancel']) {
      test('failed download releases partial file: $problem', () async {
        final f = await fixture();
        f.downloadFailure = problem;
        await expectLater(f.bootstrap(), _error(switch (problem) {
          'digest' => 'sync.errors.integrity', 'native' => 'sync.errors.network', _ => 'sync.errors.locked',
        }));
        expect(f.files, isEmpty);
        expect(f.serial, 1);
        expect(f.released, 1);
      });
    }
    for (final headOnly in [true, false]) {
      test('metadata path allocates no ciphertext ticket: headOnly=$headOnly', () async {
        final f = await fixture();
        await f.connect();
        final result = await GoogleDriveSync.instance.invoke('webdavRead', f.config,
            headOnly ? {'head_only': true} : {'etag': 'root'});
        expect(result[headOnly ? 'head_only' : 'not_modified'], isTrue);
        expect(f.serial, 0);
        expect(f.httpCalls.where((r) => r.containsKey('output_file')), isEmpty);
      });
    }
    test('empty remote allocates no ciphertext ticket', () async {
      final f = await fixture();
      f.hasVersion = false;
      expect((await f.bootstrap())['empty'], isTrue);
      expect(f.serial, 0);
    });
    for (final problem in ['', 'digest', 'destination']) {
      test('file publication preserves commit ordering: ${problem.isEmpty ? 'success' : problem}', () async {
        // 通过公开保存/发布入口覆盖 resumable 文件上传；校验失败前不得发布入口记录。
        final f = await fixture(legacy: true);
        f.hasVersion = false;
        f.uploadFailure = problem;
        await f.connect();
        final file = await SyncCiphertext.create();
        await File(file.path).writeAsBytes(f.payload);
        try {
          final result = GoogleDriveSync.instance.invoke('webdavPublish', f.config, {
            'location': f.config['location'], 'head': f.head, 'expected_head': null, 'etag': null,
            'ovb_file': file.ticket,
          });
          if (problem.isEmpty) {
            expect((await result)['published'], isTrue);
            expect(f.committed?['head'], f.head);
          } else {
            await expectLater(result, _error(problem == 'digest' ? 'sync.errors.integrity' : 'sync.errors.format'));
            expect(f.committed, isNull);
          }
          expect(f.files, hasLength(1), reason: 'The publishing caller still owns its input ticket.');
          expect(f.httpCalls.where((r) => r.containsKey('body_file')), hasLength(problem == 'destination' ? 0 : 1));
          final transferSteps = <String>[];
          for (final request in f.httpCalls) {
            final uri = Uri.parse(request['url'] as String);
            if (uri.path == '/drive/v3/about') {
              transferSteps.add('quota');
            } else if (uri.path == '/upload/drive/v3/files') {
              transferSteps.add('${request['method']} ${uri.queryParameters['uploadType'] ?? 'body'}');
            }
          }
          expect(transferSteps, [
            'quota', 'POST resumable',
            if (problem != 'destination') 'PUT body',
            if (problem.isEmpty) 'POST multipart',
          ], reason: 'Quota precedes upload; only a verified upload may commit.');
        } finally { await file.dispose(); }
        expect(f.files, isEmpty);
      });
    }
  }, skip: !Platform.isMacOS);
}
