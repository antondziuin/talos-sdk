import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _Text = Pointer<Utf8>;
typedef _Call = Pointer<Void> Function(
    _Text, _Text, _Text, _Text, _Text, _Text, _Text, _Text);
typedef _Read = _Text Function(Pointer<Void>, _Text);

final class Result {
  final Map<String, String> fields;
  Result._(Map<String, String> values) : fields = Map.unmodifiable(values);
  String operator [](String key) => fields[key] ?? '';
  bool get ok => fields['error'] == '';
  bool flag(String key) => ok && fields[key] == 'true';
  bool get valid => flag('valid');
}

final class TalosClient {
  final String server, token, anchor, version, stateDir;
  final DynamicLibrary _lib;
  late final _Call _invoke = _lib.lookupFunction<_Call, _Call>('talos_call_v1');
  late final _Read _read = _lib.lookupFunction<_Read, _Read>('talos_read_v1');
  late final _free = _lib.lookupFunction<Void Function(Pointer<Void>),
      void Function(Pointer<Void>)>('talos_free_v1');

  TalosClient(this.server, this.token, this.anchor, this.version,
      {this.stateDir = '', String? library})
      : _lib = _load(library ?? Platform.environment['TALOS_LIBRARY'] ?? '');

  static DynamicLibrary _load(String path) {
    if (!File(path).isAbsolute || !File(path).existsSync()) {
      throw ArgumentError('Expected an absolute library path');
    }
    return DynamicLibrary.open(path);
  }

  Result _call(String operation, [String arg = '', String target = '']) {
    return using((arena) {
      _Text text(String s) {
        if (s.contains('\x00')) throw ArgumentError('Embedded NUL');
        return s.toNativeUtf8(allocator: arena);
      }

      final reply = _invoke(text(operation), text(server), text(token),
          text(anchor), text(version), text(stateDir), text(arg), text(target));
      if (reply == nullptr) throw StateError('No native result');
      try {
        const keys = [
          'error',
          'status',
          'code',
          'valid',
          'decision',
          'activated',
          'offline',
          'features',
          'expires',
          'grace_until',
          'version',
          'sequence',
          'mandatory',
          'available',
          'targets',
          'downloaded',
          'sha256'
        ];
        return Result._(
            {for (final k in keys) k: _read(reply, text(k)).toDartString()});
      } finally {
        _free(reply);
      }
    });
  }

  Result status() => _call('status');
  Result activate(String key) => _call('activate', key);
  Result validate() => _call('validate');
  Result heartbeat() => _call('heartbeat');
  Result deactivate() => _call('deactivate');
  Result check({bool public = false}) =>
      _call(public ? 'public_check' : 'check');
  Result download(String path, String target, {bool public = false}) =>
      _call(public ? 'public_download' : 'download', path, target);
}
