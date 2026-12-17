import 'package:aws_common/aws_common.dart';
import 'package:aws_signature_v4/aws_signature_v4.dart';

// Internal: the store constructs the regional S3 URI and closed set of headers.
Future<Map<String, String>> signS3Headers({
  required AWSCredentials credentials,
  required String region,
  required DateTime now,
  required AWSHttpMethod method,
  required Uri uri,
  required Map<String, String> headers,
  required List<int> body,
  String? payloadHash,
  int? contentLength,
}) async {
  if (payloadHash != null && (body.isNotEmpty || contentLength == null ||
      contentLength < 0 || !RegExp(r'^[a-f0-9]{64}$').hasMatch(payloadHash))) {
    throw ArgumentError('Invalid file payload');
  }
  final AWSBaseHttpRequest request = payloadHash != null
      ? AWSStreamedHttpRequest(method: method, uri: uri, headers: headers,
          body: const Stream<List<int>>.empty(), contentLength: contentLength,
          followRedirects: false, maxRedirects: 0)
      : AWSHttpRequest(
    method: method,
    uri: uri,
    headers: headers,
    body: body,
    followRedirects: false,
    maxRedirects: 0,
  );
  final scope = AWSCredentialScope(dateTime: AWSDateTime(now), region: region, service: AWSService.s3);
  final config = S3ServiceConfiguration(signPayload: true, chunked: false);
  if (payloadHash != null) {
    // The SDK's high-level stream signer buffers bodyBytes. Compose its public
    // canonicalization and HMAC APIs with the file's bounded, precomputed hash;
    // the standard SigV4 payload and conditional headers stay fully signed.
    final canonical = CanonicalRequest(request: request, credentials: credentials,
        credentialScope: scope, contentLength: contentLength!, payloadHash: payloadHash,
        serviceConfiguration: config);
    const algorithm = AWSAlgorithm.hmacSha256;
    final sts = '${algorithm.id}\n${scope.dateTime}\n$scope\n${canonical.hash}';
    final signature = algorithm.sign(sts, algorithm.deriveSigningKey(credentials, scope));
    return {...canonical.headers, AWSHeaders.authorization:
      '${algorithm.id} Credential=${credentials.accessKeyId}/$scope, SignedHeaders=${canonical.signedHeaders}, Signature=$signature'};
  }
  final signer = AWSSigV4Signer(credentialsProvider: AWSCredentialsProvider(credentials));
  final signed = await signer.sign(request, credentialScope: scope, serviceConfiguration: config);
  return signed.headers;
}

/// Only the SigV4 query is handed to Rust. It chooses the official origin and key itself.
Future<String> signS3ReadQuery(
  AWSCredentials credentials,
  String region,
  DateTime now,
  Uri uri,
) async {
  final url =
      await AWSSigV4Signer(
        credentialsProvider: AWSCredentialsProvider(credentials),
      ).presign(
        AWSHttpRequest(
          method: AWSHttpMethod.get,
          uri: uri,
          followRedirects: false,
          maxRedirects: 0,
        ),
        credentialScope: AWSCredentialScope(
          dateTime: AWSDateTime(now),
          region: region,
          service: AWSService.s3,
        ),
        serviceConfiguration: S3ServiceConfiguration(
          signPayload: false,
          chunked: false,
        ),
        expiresIn: const Duration(seconds: 90),
      );
  return url.query;
}
