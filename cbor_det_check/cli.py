import argparse
import json
import sys
from .decode import Finding
from .encode import canonical
from .hexinput import InputError, MAX_HEX_CHARS, parse_hex
from .rules import CANON_BLOCKERS, check_bytes, result_of


class UsageError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)

    def exit(self, status=0, message=None):
        raise UsageError(message or 'invalid arguments')


def main(argv=None, stdout=None, stderr=None, opener=open):
    if argv is None:
        argv = sys.argv[1:]
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    parser = Parser(add_help=False, allow_abbrev=False)
    subs = parser.add_subparsers(dest='command', parser_class=Parser)
    for command in ('check', 'canon'):
        sub = subs.add_parser(command, add_help=False, allow_abbrev=False)
        sub.add_argument('hex', nargs='?')
        sub.add_argument('--file')
        sub.add_argument('--json', action='store_true')
        sub.add_argument('--strict', action='store_true')
        sub.add_argument('--length-first', action='store_true')
        sub.add_argument('--max-depth', default='256')
    try:
        args = parser.parse_args(argv)
        if args.command is None:
            raise UsageError('a command is required: check or canon')
        if (args.hex is None) == (args.file is None):
            raise UsageError('give exactly one of HEX or --file')
        depth = args.max_depth
        if not 1 <= len(depth) <= 3 or any(c not in '0123456789' for c in depth) or not 1 <= int(depth) <= 256:
            raise UsageError('--max-depth must be a whole number from 1 to 256')
        depth = int(depth)
        if args.file is not None:
            try:
                with opener(args.file, 'rb') as handle:
                    content = handle.read(MAX_HEX_CHARS + 1)
            except OSError:
                raise UsageError('cannot read the input file')
            if len(content) > MAX_HEX_CHARS:
                raise UsageError('the input file is larger than 1048576 bytes')
            try:
                source = content.decode('ascii')
            except UnicodeDecodeError:
                raise UsageError('the input file is not ASCII')
        else:
            source = args.hex
        data = parse_hex(source)
    except (UsageError, InputError) as exc:
        stderr.write('cbor-det-check: error: ' + json.dumps(str(exc))[1:-1] + '\n')
        return 2
    item, findings = check_bytes(data, args.length_first, depth)
    blocked = item is None or any(f.code in CANON_BLOCKERS for f in findings) or (args.strict and any(f.severity != 'error' for f in findings))
    encoded = None
    if args.command == 'canon' and not blocked:
        try:
            encoded = canonical(item, args.length_first).hex()
        except RecursionError:
            findings = [Finding('error', 'TOO_DEEP', 0, 'nesting is deeper than %d levels' % depth)]
            blocked = True
    summary = {'errors': sum(f.severity == 'error' for f in findings), 'warnings': sum(f.severity == 'warning' for f in findings), 'infos': sum(f.severity == 'info' for f in findings)}
    if args.json:
        obj = {'findings': [f._asdict() for f in findings], 'summary': summary}
        if args.command == 'check':
            obj.update({'bytes': len(data), 'result': result_of(findings)})
        else:
            obj['canon'] = encoded
        stdout.write(json.dumps(obj, sort_keys=True) + '\n')
    elif args.command == 'canon' and not blocked:
        stdout.write(encoded + '\n')
    else:
        if args.command == 'check':
            stdout.write('bytes: %d\n' % len(data))
        for f in findings:
            stdout.write('%s %s at %d: %s\n' % (f.severity, f.code, f.offset, f.message))
        if args.command == 'check':
            stdout.write('result: %s\n' % result_of(findings))
        else:
            stdout.write('canon: refused\n')
        stdout.write('summary: %d errors, %d warnings, %d infos\n' % (summary['errors'], summary['warnings'], summary['infos']))
    if args.command == 'canon':
        return 1 if blocked else 0
    return 1 if summary['errors'] or (args.strict and (summary['warnings'] or summary['infos'])) else 0


if __name__ == '__main__':
    sys.exit(main())
