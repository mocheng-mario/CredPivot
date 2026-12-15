import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:aws_common/aws_common.dart' show AWSHttpMethod;
import 'package:credpivot_aws_s3/credpivot_aws_s3.dart';
import 'package:credpivot_aws_s3/src/sign_s3_headers.dart';
import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// In-memory S3 semantics, not a real endpoint, account, vault or credential.
final target = AwsS3Target(
  region: 'ap-northeast-1',
  bucket: 'sample.unit',
  prefix: 'test/vault',
);
const key = AWSCredentials(
  'SYNTHETICACCESS',
  'synthetic-secret',
  'fixture-session-token',
);
final fixed = DateTime.utc(2026, 11, 1);
Uint8List bytes(String s) => Uint8List.fromList(utf8.encode(s));
Uint8List head(
  String revision,
  Uint8List snapshot, {
  String? path,
  String? hash,
}) => bytes(
  jsonEncode({
    'format': 'credpivot-sync',
    'snapshot': path ?? 'snapshots/credpivot_$revision.ovb',
    'sha256': hash ?? sha256.convert(snapshot).toString(),
    'mac': 'ab' * 32,
    'revision': revision,
  }),
);
final denied = (S3Failure code) =>
    throwsA(isA<S3SyncException>().having((e) => e.code, 'code', code));
Future<void> allowed(S3HeadObservation base, Uint8List candidate) async {}
String keyOf(http.Request r) =>
    r.url.path.substring('/sample.unit/test/vault/'.length);

class MemoryS3 {
  final objects = <String, Uint8List>{};
  final etags = <String, String>{};
  final calls = <http.Request>[];
  int revision = 0;
  FutureOr<http.Response?> Function(http.Request)? before;
  FutureOr<http.Response?> Function(http.Request)? after;
  int get puts => calls.where((c) => c.method == 'PUT').length;
  AwsS3VaultStore store({Future<AWSCredentials> Function()? credentials}) =>
      AwsS3VaultStore(
        target: target,
        clock: () => fixed,
        credentials: credentials ?? () async => key,
        client: MockClient(handle),
      );
  Future<http.Response> handle(http.Request r) async {
    expect(r.url.scheme, 'https');
    expect(r.url.host, 's3.ap-northeast-1.amazonaws.com');
    expect(r.url.path, startsWith('/sample.unit/test/vault/'));
    expect(r.url.hasQuery, isFalse);
    expect(r.followRedirects, isFalse);
    calls.add(r);
    final k = keyOf(r), override = await before?.call(r);
    if (override != null) return override;
    if (r.method == 'GET') {
      if (!objects.containsKey(k))
        return http.Response('<Error><Code>NoSuchKey</Code></Error>', 404);
      return http.Response.bytes(
        objects[k]!,
        200,
        headers: {'etag': etags[k]!},
      );
    }
    expect(r.method, 'PUT');
    final create = r.headers['if-none-match'], replace = r.headers['if-match'];
    expect((create == '*') != (replace != null), isTrue);
    if (create == '*' && objects.containsKey(k) ||
        replace != null && replace != etags[k]) {
      return http.Response('', 412);
    }
    objects[k] = Uint8List.fromList(r.bodyBytes);
    etags[k] =
        '"opaque-${++revision}/x"'; // Never use this as a payload checksum.
    return await after?.call(r) ?? http.Response('', 200);
  }
}

void main() {
  test(
    'R2 fixes the official account host, auto signing, locations, conditional concurrency and archive',
    () async {
      final account = '01' * 16, other = 'fe' * 16;
      AwsS3Target r2(String id) => AwsS3Target(
        channel: 'r2',
        accountId: id,
        region: 'auto',
        bucket: 'sample-unit',
        prefix: 'test/vault',
      );
      final t = r2(account),
          calls = <http.Request>[],
          objects = <String, List<int>>{},
          versions = <String, String>{};
      expect(t.location, isNot(r2(other).location));
      for (final invalid in [
        '',
        'wrong.example',
        account.toUpperCase() + 'A',
      ]) {
        expect(() => r2(invalid), throwsA(isA<S3SyncException>()));
      }
      final s = AwsS3VaultStore(
        target: t,
        credentials: () async => key,
        clock: () => fixed,
        client: MockClient((r) async {
          calls.add(r);
          expect(r.url.host, '$account.r2.cloudflarestorage.com');
          expect(r.url.path, startsWith('/sample-unit/test/vault/'));
          expect(r.headers['authorization'], contains('/auto/s3/aws4_request'));
          expect(r.followRedirects, false);
          final k = r.url.pathSegments.skip(3).join('/');
          if (r.method == 'GET') {
            if (!objects.containsKey(k))
              return http.Response(
                '<Error><Code>NoSuchKey</Code></Error>',
                404,
              );
            return http.Response.bytes(
              objects[k]!,
              200,
              headers: {'etag': versions[k]!},
            );
          }
          expect(r.method, 'PUT');
          final previous = r.headers['if-match'],
              create = r.headers['if-none-match'] == '*';
          expect(create != (previous != null), true);
          if (create && objects.containsKey(k) ||
              previous != null && previous != versions[k])
            return http.Response('', 412);
          objects[k] = r.bodyBytes;
          versions[k] = '"v${calls.length}"';
          return http.Response('', 200);
        }),
      );
      addTearDown(s.close);
      final data = bytes('encrypted synthetic fixture');
      final first = head('A', data), next = head('B', data);
      final empty = await s.readHead();
      await s.publishPrepared(
        expected: empty,
        preparedHead: first,
        encryptedSnapshot: data,
        authorize: allowed,
      );
      final old = await s.readHead();
      await s.protectPrevious(old, () async {});
      expect(await s.readSnapshot(old), data);
      final grants = await s.proofQueries(first, archived: true);
      expect(
        grants.values.every(
          (v) => Uri.splitQueryString(
            v,
          )['X-Amz-Credential']!.contains('/auto/s3/aws4_request'),
        ),
        true,
      );
      await s.publishPrepared(
        expected: old,
        preparedHead: next,
        encryptedSnapshot: data,
        authorize: allowed,
      );
      await expectLater(
        s.publishPrepared(
          expected: old,
          preparedHead: first,
          encryptedSnapshot: data,
          authorize: allowed,
        ),
        denied(S3Failure.conflict),
      );
      expect((await s.readHead()).bytes, next);
    },
  );
  test(
    'archive retains byte-exact head and ciphertext with create-only writes and object-scoped temporary GET grants',
    () async {
      final m = MemoryS3(), s = m.store(), b = bytes('synthetic ciphertext');
      addTearDown(s.close);
      final h = head('A', b), snapshot = 'snapshots/credpivot_A.ovb';
      m.objects['head.json'] = h;
      m.objects[snapshot] = b;
      m.etags['head.json'] = '"version-a"';
      m.etags[snapshot] = '"s1"';
      final old = await s.readHead();
      await s.protectPrevious(old, () async {});
      await s.protectPrevious(old, () async {});
      final prefix = 'history/protected/v1/${'ab' * 32}';
      expect(m.objects['$prefix/head.json'], h);
      expect(m.objects['$prefix/snapshot.ovb'], b);
      expect(
        m.calls
            .where((c) => c.method == 'PUT')
            .every(
              (r) =>
                  r.headers['if-none-match'] == '*' &&
                  keyOf(r).startsWith(prefix),
            ),
        true,
      );
      final q = await s.proofQueries(h, archived: true);
      expect(q.keys.toSet(), {'live', 'archived', 'snapshot'});
      final signs = <String>{};
      for (final value in q.values) {
        final fields = Uri.splitQueryString(value);
        expect(fields['X-Amz-Date'], '20261101T000000Z');
        expect(fields['X-Amz-Expires'], '90');
        expect(value, contains('%2Fap-northeast-1%2Fs3%2Faws4_request'));
        expect(fields.keys.toSet(), {
          'X-Amz-Algorithm',
          'X-Amz-Credential',
          'X-Amz-Date',
          'X-Amz-Expires',
          'X-Amz-SignedHeaders',
          'X-Amz-Security-Token',
          'X-Amz-Signature',
        });
        expect(fields['X-Amz-SignedHeaders'], 'host');
        expect(fields['X-Amz-Security-Token'], 'fixture-session-token');
        expect(fields['X-Amz-Algorithm'], 'AWS4-HMAC-SHA256');
        expect(value.contains('synthetic-secret'), false);
        signs.add(fields['X-Amz-Signature']!);
      }
      expect(signs, hasLength(3));
      expect(m.calls.any((r) => r.method == 'DELETE'), false);
    },
  );
  test(
    'lost protected snapshot response performs only readback and retains the current entry',
    () async {
      final m = MemoryS3(), s = m.store(), b = bytes('fixture-loss');
      addTearDown(s.close);
      m.objects['head.json'] = head('A', b);
      m.objects['snapshots/credpivot_A.ovb'] = b;
      m.etags['head.json'] = '"old"';
      m.etags['snapshots/credpivot_A.ovb'] = '"blob"';
      final old = await s.readHead(),
          prefix = 'history/protected/v1/${'ab' * 32}';
      m.after = (r) {
        if (keyOf(r) == '$prefix/snapshot.ovb') {
          m.after = null;
          throw const FormatException('lost fixture reply');
        }
        return null;
      };
      await expectLater(
        s.protectPrevious(old, () async {}),
        denied(S3Failure.writeUnconfirmed),
      );
      expect(m.puts, 1);
      expect(keyOf(m.calls.last), '$prefix/snapshot.ovb');
      expect(m.calls.last.method, 'GET');
      expect(m.objects.containsKey('$prefix/head.json'), isFalse);
      expect(m.etags['head.json'], '"old"');
      await s.protectPrevious(old, () async {});
      expect(m.puts, 2);
    },
  );
  test(
    'final authorization follows delayed credential lookup and signing',
    () async {
      final m = MemoryS3(),
          gate = Completer<AWSCredentials>(),
          waiting = Completer<void>();
      int reads = 0;
      bool valid = true;
      final s = m.store(
        credentials: () async {
          if (++reads == 2) {
            waiting.complete();
            return gate.future;
          }
          return key;
        },
      );
      addTearDown(s.close);
      final empty = await s.readHead(), blob = bytes('fixture');
      final pending = expectLater(
        s.publishPrepared(
          expected: empty,
          preparedHead: head('A', blob),
          encryptedSnapshot: blob,
          authorize: (_, __) async {
            if (!valid) throw const S3SyncException(S3Failure.cancelled);
          },
        ),
        denied(S3Failure.cancelled),
      );
      await waiting.future;
      valid = false;
      gate.complete(key);
      await pending;
      expect(m.puts, 0);
    },
  );
  test('server error after sending is unresolved and never retried', () async {
    final m = MemoryS3(), s = m.store();
    addTearDown(s.close);
    final old = await s.readHead(), blob = bytes('fixture');
    m.before = (r) => r.method == 'PUT' ? http.Response('', 503) : null;
    await expectLater(
      s.publishPrepared(
        expected: old,
        preparedHead: head('A', blob),
        encryptedSnapshot: blob,
        authorize: allowed,
      ),
      denied(S3Failure.writeUnconfirmed),
    );
    expect(m.puts, 1);
  });
  test(
    'readback requires the same current ETag after snapshot verification',
    () async {
      final m = MemoryS3(), s = m.store();
      addTearDown(s.close);
      final blob = bytes('verified'),
          raw = head('A', blob),
          old = await s.readHead();
      await s.publishPrepared(
        expected: old,
        preparedHead: raw,
        encryptedSnapshot: blob,
        authorize: allowed,
      );
      final h = await s.readHead();
      int writes = m.puts;
      m.before = (r) {
        if (r.method == 'GET' && keyOf(r).startsWith('snapshots/'))
          m.etags['head.json'] = '"new-tag"';
        return null;
      };
      await expectLater(s.readSnapshot(h), denied(S3Failure.conflict));
      m.etags['head.json'] = h.etag!;
      await expectLater(s.confirmPrepared(raw), denied(S3Failure.conflict));
      expect(m.puts, writes);
    },
  );
  test('matches AWS published S3 GET Object header signature (offline)', () async {
    // AWS public documentation fixture, deliberately not live credentials:
    // https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html
    const example = AWSCredentials(
      'AKIAIOSFODNN7EXAMPLE',
      'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    );
    final headers = await signS3Headers(
      credentials: example,
      region: 'us-east-1',
      now: DateTime.utc(2013, 5, 24),
      method: AWSHttpMethod.get,
      uri: Uri.https('examplebucket.s3.amazonaws.com', '/test.txt'),
      headers: {'range': 'bytes=0-9'},
      body: [],
    );
    expect(
      headers['authorization'],
      endsWith(
        'Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41',
      ),
    );
  });

  test(
    'create, read and replace keep both kinds of precondition and token on the wire',
    () async {
      final mem = MemoryS3(), s = mem.store();
      addTearDown(s.close);
      final old = await s.readHead();
      expect(old.isMissing, isTrue);
      final snapshot = bytes('synthetic ciphertext A'),
          candidate = head('A', snapshot);
      final checks = <Uint8List>[];
      final created = await s.publishPrepared(
        expected: old,
        preparedHead: candidate,
        encryptedSnapshot: snapshot,
        authorize: (expected, current) async {
          expect(expected, same(old));
          checks.add(current);
        },
      );
      expect(checks, hasLength(3));
      expect(created.bytes, orderedEquals(candidate));
      expect(await s.readSnapshot(created), orderedEquals(snapshot));
      final next = bytes('synthetic ciphertext B');
      await s.publishPrepared(
        expected: created,
        preparedHead: head('B', next),
        encryptedSnapshot: next,
        authorize: allowed,
      );
      final puts = mem.calls.where((r) => r.method == 'PUT').toList();
      expect(puts.map(keyOf), [
        'snapshots/credpivot_A.ovb',
        'head.json',
        'snapshots/credpivot_B.ovb',
        'head.json',
      ]);
      expect(puts.last.headers['if-match'], created.etag);
      for (final r in puts) {
        final auth = r.headers['authorization']!;
        expect(
          auth,
          contains(
            r.headers.containsKey('if-match') ? 'if-match' : 'if-none-match',
          ),
        );
        expect(auth, contains('x-amz-security-token'));
        expect(r.headers['x-amz-security-token'], 'fixture-session-token');
        expect(
          r.headers['x-amz-content-sha256'],
          sha256.convert(r.bodyBytes).toString(),
        );
      }
    },
  );

  test('two clients with same preview cannot both publish', () async {
    final mem = MemoryS3(), a = mem.store(), b = mem.store();
    addTearDown(a.close);
    addTearDown(b.close);
    final start = bytes('base'), base = await a.readHead();
    final prior = await a.publishPrepared(
      expected: base,
      preparedHead: head('start', start),
      encryptedSnapshot: start,
      authorize: allowed,
    );
    final priorB = await b.readHead();
    final barrier = Completer<void>();
    var arrivals = 0;
    mem.before = (r) async {
      if (r.method == 'PUT' && keyOf(r) == 'head.json') {
        if (++arrivals == 2) barrier.complete();
        await barrier.future;
      }
      return null;
    };
    Future<bool> compete(
      AwsS3VaultStore s,
      S3HeadObservation observed,
      String id,
    ) async {
      final snapshot = bytes(id);
      try {
        await s.publishPrepared(
          expected: observed,
          preparedHead: head(id, snapshot),
          encryptedSnapshot: snapshot,
          authorize: allowed,
        );
        return true;
      } on S3SyncException catch (e) {
        expect(e.code, S3Failure.conflict);
        return false;
      }
    }

    final results = await Future.wait([
      compete(a, prior, 'A'),
      compete(b, priorB, 'B'),
    ]);
    expect(results.where((x) => x), hasLength(1));
    expect(arrivals, 2);
    final winner = results.first ? 'A' : 'B';
    expect(
      mem.objects['head.json'],
      orderedEquals(head(winner, bytes(winner))),
    );
  });

  for (final status in [409, 412]) {
    test(
      'head $status never becomes a retry without the precondition',
      () async {
        final m = MemoryS3(), s = m.store();
        addTearDown(s.close);
        final old = await s.readHead(), data = bytes('fixture');
        m.before = (r) => r.method == 'PUT' && keyOf(r) == 'head.json'
            ? http.Response('', status)
            : null;
        await expectLater(
          s.publishPrepared(
            expected: old,
            preparedHead: head('aa', data),
            encryptedSnapshot: data,
            authorize: allowed,
          ),
          denied(S3Failure.conflict),
        );
        expect(m.puts, 2);
        expect(m.objects.containsKey('head.json'), isFalse);
      },
    );
  }

  test(
    'immutable snapshot collision must match the expected SHA; never overwrite it',
    () async {
      final m = MemoryS3(), s = m.store();
      addTearDown(s.close);
      final old = await s.readHead(), data = bytes('chosen');
      m.objects['snapshots/credpivot_same.ovb'] = bytes('different');
      m.etags['snapshots/credpivot_same.ovb'] = '"same-key"';
      await expectLater(
        s.publishPrepared(
          expected: old,
          preparedHead: head('same', data),
          encryptedSnapshot: data,
          authorize: allowed,
        ),
        denied(S3Failure.invalidObject),
      );
      expect(m.puts, 1);
      expect(m.objects.keys, ['snapshots/credpivot_same.ovb']);
      m.objects['snapshots/credpivot_same.ovb'] = data;
      await s.publishPrepared(
        expected: old,
        preparedHead: head('same', data),
        encryptedSnapshot: data,
        authorize: allowed,
      );
      expect(m.etags['snapshots/credpivot_same.ovb'], '"same-key"');
    },
  );

  test(
    'lost head response is unknown; reconciliation is read-only and checks content',
    () async {
      final m = MemoryS3(), s = m.store();
      addTearDown(s.close);
      final old = await s.readHead(),
          data = bytes('A'),
          candidate = head('aa', data);
      m.after = (r) {
        if (keyOf(r) == 'head.json')
          throw http.ClientException('simulated loss');
        return null;
      };
      await expectLater(
        s.publishPrepared(
          expected: old,
          preparedHead: candidate,
          encryptedSnapshot: data,
          authorize: allowed,
        ),
        denied(S3Failure.writeUnconfirmed),
      );
      expect(m.puts, 2);
      expect(
        (await s.confirmPrepared(candidate)).bytes,
        orderedEquals(candidate),
      );
      m.objects['snapshots/credpivot_aa.ovb'] = bytes('changed');
      await expectLater(
        s.confirmPrepared(candidate),
        denied(S3Failure.invalidObject),
      );
      expect(m.puts, 2);
    },
  );

  test(
    'forbidden, missing bucket, generic 404 and redirects are not an empty prefix',
    () async {
      final m = MemoryS3(), s = m.store();
      addTearDown(s.close);
      for (final item in [
        (403, '<Error><Code>AccessDenied</Code></Error>', S3Failure.forbidden),
        (
          404,
          '<Error><Code>NoSuchBucket</Code></Error>',
          S3Failure.unavailable,
        ),
        (404, 'not here', S3Failure.unavailable),
        (307, '', S3Failure.unavailable),
      ]) {
        m.before = (_) => http.Response(
          item.$2,
          item.$1,
          headers: {'location': 'https://not-used.example.test/'},
        );
        await expectLater(s.readHead(), denied(item.$3));
      }
      expect(m.calls, hasLength(4));
      expect(m.puts, 0);
    },
  );

  test(
    'unsafe reference, invalid ETag, digest mismatch or unrelated observation cannot issue a PUT',
    () async {
      final m = MemoryS3(), s = m.store(), other = m.store();
      addTearDown(s.close);
      addTearDown(other.close);
      expect(
        () => AwsS3Target(
          region: 'us-east-1/other',
          bucket: 'valid',
          prefix: 'x',
        ),
        denied(S3Failure.configuration),
      );
      expect(
        () => AwsS3Target(
          region: 'us-east-1',
          bucket: 'valid',
          prefix: 'x/../bad',
        ),
        denied(S3Failure.configuration),
      );
      final missing = await other.readHead(),
          orig = await s.readHead(),
          data = bytes('A');
      await expectLater(
        s.publishPrepared(
          expected: missing,
          preparedHead: head('a', data),
          encryptedSnapshot: data,
          authorize: allowed,
        ),
        denied(S3Failure.invalidObject),
      );
      await expectLater(
        s.publishPrepared(
          expected: orig,
          preparedHead: head('a', data, path: 'elsewhere/other'),
          encryptedSnapshot: data,
          authorize: allowed,
        ),
        denied(S3Failure.invalidObject),
      );
      await expectLater(
        s.publishPrepared(
          expected: orig,
          preparedHead: head('a', data, hash: '00' * 32),
          encryptedSnapshot: data,
          authorize: allowed,
        ),
        denied(S3Failure.invalidObject),
      );
      m.before = (_) =>
          http.Response.bytes(head('a', data), 200, headers: {'etag': '*'});
      await expectLater(s.readHead(), denied(S3Failure.invalidObject));
      expect(m.puts, 0);
    },
  );

  test(
    'requires fresh explicit credentials and reauthorizes after snapshot before writing head',
    () async {
      final m = MemoryS3(),
          expired = m.store(
            credentials: () async =>
                AWSCredentials('FIXTURE', 'only', 'test', fixed),
          );
      addTearDown(expired.close);
      await expectLater(expired.readHead(), denied(S3Failure.credentials));
      expect(m.calls, isEmpty);
      final s = m.store();
      addTearDown(s.close);
      final old = await s.readHead(), data = bytes('pending');
      int called = 0;
      await expectLater(
        s.publishPrepared(
          expected: old,
          preparedHead: head('a', data),
          encryptedSnapshot: data,
          authorize: (_, __) async {
            if (++called == 2) throw const S3SyncException(S3Failure.cancelled);
          },
        ),
        denied(S3Failure.cancelled),
      );
      expect(m.puts, 1);
      expect(m.objects.containsKey('head.json'), isFalse);
    },
  );

  test(
    'cancellation during credential lookup prevents sending or stale completion',
    () async {
      final m = MemoryS3(),
          ready = Completer<AWSCredentials>(),
          entered = Completer<void>();
      final s = m.store(
        credentials: () {
          entered.complete();
          return ready.future;
        },
      );
      addTearDown(s.close);
      final outcome = expectLater(s.readHead(), denied(S3Failure.cancelled));
      await entered.future;
      s.cancel();
      await outcome;
      ready.complete(key);
      await Future<void>.delayed(Duration.zero);
      expect(m.calls, isEmpty);
    },
  );

  test(
    'read-back and writes enforce 64 MiB snapshot and 64 KiB head limits',
    () async {
      final m = MemoryS3(), s = m.store();
      addTearDown(s.close);
      final initial = await s.readHead();
      expect(AwsS3VaultStore.maxSnapshotBytes, 64 << 20);
      await expectLater(
        s.publishPrepared(
          expected: initial,
          preparedHead: head('a', bytes('small')),
          encryptedSnapshot: Uint8List((64 << 20) + 1),
          authorize: allowed,
        ),
        denied(S3Failure.tooLarge),
      );
      m.before = (_) => http.Response.bytes(
        Uint8List((64 << 10) + 1),
        200,
        headers: {'etag': '"tag"'},
      );
      await expectLater(s.readHead(), denied(S3Failure.tooLarge));
      expect(m.puts, 0);
    },
  );

  test(
    'chunked response without Content-Length is bounded before acceptance',
    () async {
      final s = AwsS3VaultStore(
        target: target,
        credentials: () async => key,
        client: MockClient.streaming(
          (r, body) async => http.StreamedResponse(
            Stream.fromIterable([Uint8List(64 << 10), Uint8List(1)]),
            200,
            headers: {'etag': '"opaque"'},
          ),
        ),
      );
      addTearDown(s.close);
      await expectLater(s.readHead(), denied(S3Failure.tooLarge));
    },
  );
}
