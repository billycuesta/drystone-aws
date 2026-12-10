"""Conservative reference recognition for configuration review (never for masking)."""

import math
import re
from collections import Counter
from urllib.parse import unquote

from drystone.core import runlog as patterns

_REFERENCE_END = r"""(?=$|[\s"',;)}\]])"""
_QUOTED_END = re.compile(r"(?=$|[\s,;)}\]])")
_VARIABLE = re.compile(
    r"(?<![\\$])\$(?:[a-zA-Z_][a-zA-Z0-9_]*|\{[a-zA-Z_][a-zA-Z0-9_]*\})" + _REFERENCE_END
)
_UPPER_VARIABLE = re.compile(r"\$(?:[A-Z_]+|\{[A-Z_]+\})")
_COMMAND = re.compile(
    r"""(?<![\\$])(?:\$\((?:[^()'"\\\r\n]|\\\r?\n|\\[^\r\n]|"[^"\r\n]*"|'[^'\r\n]*')+\)"""
    r"""|`(?:[^`'"\\\r\n]|\\\r?\n|"[^"\r\n]*"|'[^'\r\n]*')+`)""" + _REFERENCE_END
)
# Only simple argv syntax is eligible. Don't normalize away shell quoting, redirects,
# pipelines, escapes or expansions before deciding if a command is a reference.
_WORD = re.compile(
    r"""(?:"[^"\\`\r\n]*"|'[^'\r\n]*'|\$\{[a-zA-Z_][a-zA-Z0-9_]*\}|[^\s'"`\\|&;<>()[\]{}*?!])+"""
)
_AWS_ID = re.compile(
    r"(?<![\w/.-])(?:i|lt|vol|snap|ami|vpc|subnet|sg|eni|rtb|igw|nat|vpce|fs)"
    r"-[0-9a-f]{8}(?:[0-9a-f]{9})?" + _REFERENCE_END
)
_REGION = r"[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}"
_ARN = re.compile(
    r"(?<![\w/.-])arn:(?P<partition>aws|aws-cn|aws-us-gov):(?P<service>[a-z0-9-]+):"
    rf"(?P<region>{_REGION})?:(?P<account>[0-9]{{12}}|aws)?:(?P<resource>[A-Za-z0-9_./:+=-]+)"
    + _REFERENCE_END
)
# Only these services have ARNs without both a region and an account.
_GLOBAL_ARN_SERVICES = frozenset({"iam", "s3", "route53", "cloudfront", "organizations"})
_ARN_TAIL = re.compile(r"(?:^|[/:])([A-Za-z0-9/+]{40}|[A-Za-z0-9/+]{39}=|[A-Za-z0-9/+]{38}==)$")
_URL = re.compile(
    r"(?<![\w/+.-])(?P<scheme>[a-z][a-z0-9+.-]*)://"
    r"(?P<host>[a-z0-9][a-z0-9.-]*|\[[0-9a-f:]+\])(?::[0-9]{1,5})?"
    r"(?P<path>(?:/[a-z0-9._~%/:+\-=]*)?)(?P<suffix>[?#][^\s\"',;)}\]]*)?" + _REFERENCE_END,
    re.IGNORECASE,
)
_URL_SCHEMES = frozenset(
    "http https s3 sqs sns postgres postgresql mysql mariadb redis rediss amqp amqps "
    "mongodb mongodb+srv mssql jdbc ftp ftps sftp ldap ldaps grpc grpcs ws wss".split()
)
_WEBHOOK_PATHS = {
    "hooks.slack.com": re.compile(
        r"/services/[^/]+/[^/]+/([^/]{24,})$|/(?:triggers|workflows)/[^/]+/[^/]+/([^/]{16,})$"
    ),
    "outlook.office.com": re.compile(r"/webhook(?:b2)?/([^/]{16,})"),
    "outlook.office365.com": re.compile(r"/webhook(?:b2)?/([^/]{16,})"),
    "discord.com": re.compile(r"/api/(?:v\d+/)?webhooks/\d+/([^/]{24,})$"),
    "discordapp.com": re.compile(r"/api/(?:v\d+/)?webhooks/\d+/([^/]{24,})$"),
    "api.telegram.org": re.compile(r"/bot\d+:([^/]{24,})(?:/|$)"),
}
_SQS_HOST = re.compile(rf"sqs\.{_REGION}\.amazonaws\.com(?:\.cn)?")
_SQS_DEPLOYMENT_PATH = re.compile(
    rf"/[0-9]{{12}}/([a-zA-Z0-9_-]+)-[0-9]{{12}}-{_REGION}(?:\.fifo)?"
)
_IDENTIFIER_SUFFIX = re.compile(r"(?:^|[_-])(arn|url|uri|endpoint|queue|topic|region|id)$", re.I)
_BUCKET_FIELD = re.compile(r"(?:[a-z0-9_.-]*[_-])?bucket(?:[_-]name)?", re.I)
_DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_BUCKET_NAME = re.compile(rf"{_DNS_LABEL}(?:\.{_DNS_LABEL})*")
_FIELD_HINT = re.compile(patterns._SECRETISH_NAME, re.I)
_COMPOUND_NAME = rf"{patterns._SECRETISH_NAME}[_.-][a-z0-9_.-]+"
_COMPOUND_HINT = re.compile(_COMPOUND_NAME, re.I)
# Scanning text uses bounded names: an unbounded prefix makes every start position quadratic.
assert patterns._SECRETISH_NAME.startswith("[A-Za-z0-9_.-]*")
BOUNDED_SECRETISH_NAME = patterns._SECRETISH_NAME.replace(
    "[A-Za-z0-9_.-]*", "[A-Za-z0-9_.-]{0,100}", 1
)
_BOUNDED_COMPOUND_NAME = rf"{BOUNDED_SECRETISH_NAME}[_.-][a-z0-9_.-]{{1,100}}"
_SECRET_PREFIX = (
    rf"(?<![a-z0-9_./:-])[\"']?(?:{_BOUNDED_COMPOUND_NAME}|{BOUNDED_SECRETISH_NAME})"
    r"[\"']?[ \t]*[=:][ \t]*"
)

# Names that only the configuration review treats as secret (never the model masker).
_REVIEW_WORDS = (
    r"(?:pgpass|pass(?:wd|phrase)?|pwd|pw|psk|creds?|hmac|salt|pepper"
    r"|hmac[_-]?key|pass[_-]?(?:phrase|word|code|key)|secret[_-]?key"
    r"|(?:signing|encryption|session|license|access|auth)[_-]?key)s?"
)
_REVIEW_NAME = re.compile(rf"(?:[A-Za-z0-9_.-]{{0,100}}[_.-])?{_REVIEW_WORDS}", re.I)
_REVIEW_CAMEL = re.compile(
    r"[A-Za-z0-9_.-]{0,100}[a-z0-9]"
    r"(?:Pass|Passwd|Passphrase|Pwd|Pw|Psk|Creds?|Hmac|Salt|Pepper"
    r"|HmacKey|Pass(?:Phrase|Word|Code|Key)|SecretKey"
    r"|(?:Signing|Encryption|Session|License|Access|Auth)Key)s?"
)
# A name that starts with a camelCase review word (hmacKey, passPhrase, HmacKey).
_REVIEW_CAMEL_HEAD = re.compile(
    r"[Hh]macKey|[Pp]ass(?:Phrase|Word|Code|Key)|[Ss]ecretKey|[Pp]epper"
    r"|(?:[Ss]igning|[Ee]ncryption|[Ss]ession|[Ll]icense|[Aa]ccess|[Aa]uth)Key"
)
_SHORT_VALUE_NAME = re.compile(
    r"(?i:pass|[A-Za-z0-9_.-]*[_.-](?:pass|pwd))|[A-Za-z0-9_.-]*[a-z0-9](?:Pass|Pwd)"
)
# A key=value pair that starts at a known position (no lookbehind: it follows Environment=).
_INNER = re.compile(
    r"""["']?(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,63})["']?[ \t]*=[ \t]*"""
    r"""(?:"(?P<dq>[^"\r\n]*)"|'(?P<sq>[^'\r\n]*)'|(?P<plain>[^\s,;}"']*))"""
)
_LITERAL_WORDS = {"true", "false", "yes", "no", "on", "off", "null", "none", "nil"}
_INNER_WORD = re.compile(r"\S+")
_URLISH_FIELD = re.compile(
    r"(?:[A-Za-z0-9_.-]*[_-])?(?:url|uri|dsn)|(?:[A-Za-z0-9_.-]*[_-])?connection[_-]?string", re.I
)
_SECRET_TOKEN = re.compile(r"[A-Za-z0-9_+=-]{8,256}")
_ASSIGN = re.compile(
    r"""(?<![A-Za-z0-9_./:$-])["']?(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,63})["']?[ \t]*[=:][ \t]*"""
    r"""(?:"(?P<dq>[^"\r\n]*)"|'(?P<sq>[^'\r\n]*)'|(?P<plain>[^\s,;}"']+))"""
)


def _review_name(name):
    return bool(
        _REVIEW_NAME.fullmatch(name)
        or _REVIEW_CAMEL.fullmatch(name)
        or _REVIEW_CAMEL_HEAD.fullmatch(name)
    )


def _secret_token(value):
    """A single mixed-class token: a password, not a host name or a word."""
    return bool(
        _SECRET_TOKEN.fullmatch(value)
        and re.search(r"[a-z]", value)
        and re.search(r"[A-Z]", value)
        and re.search(r"[0-9]", value)
    )


_BARE_REFERENCE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})")
_DEFAULT_EXPANSION = re.compile(
    r"\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=+?](?P<text>[^{}]*|\$\{[A-Za-z_][A-Za-z0-9_]*\})\}"
)
_QUOTED_HEREDOC = re.compile(
    r"""<<-?[ \t]*(?:'([A-Za-z_]\w*)'|"([A-Za-z_]\w*)"|\\([A-Za-z_]\w*))[^\n]*\n"""
)
_YAML_KEY = re.compile(
    r"""[ \t]*(?:-[ \t]+)?(?:"[^"\r\n]{1,64}"|'[^'\r\n]{1,64}'|[A-Za-z0-9_.-]{1,64})"""
    r"""[ \t]*:[ \t]*["']?"""
)
_JSON_KEY = re.compile(r"""[{,][ \t]*(?:"[^"\r\n]{1,64}"|'[^'\r\n]{1,64}')[ \t]*:[ \t]*["']?$""")
_USERINFO = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{0,63}://(?P<info>[^\s/@]{1,512})@")
_COMMAND_WORD = re.compile(r"\b(?:curl|wget)\b")
_CLI_VALUE = (
    r"""(?:"(?P<dq>[^"\r\n$][^"\r\n]*)"|'(?P<sq>[^'\r\n$][^'\r\n]*)'|(?P<bare>[^\s"'$][^\s"']*))"""
)
_CLI_USER = re.compile(
    r"""(?<=[ \t])(?:-[A-Za-z]*u[ \t]*|--(?:proxy-)?user(?:=|[ \t]+))["']?[^\s"':$]*:"""
    + _CLI_VALUE
)
_CLI_PASSWORD = re.compile(
    r"(?<=[ \t])--(?:(?:http-|ftp-|proxy-)?password|(?:proxy-)?pass|(?:proxy-)?key-pass"
    r"|oauth2-bearer)(?:=|[ \t]+)" + _CLI_VALUE
)
_SECRET_VALUE_CONTEXT = re.compile(_SECRET_PREFIX + r"[\"']?", re.I)
_HINTED_KV = re.compile(
    _SECRET_PREFIX + r"""(?:(?P<quote>["'])(?P<quoted>[^\r\n]*?)(?P=quote)|(?P<plain>[^\s,;}]+))""",
    re.I,
)


_GLUED_LITERAL = re.compile(r"[^\s,;)}\]\"']+")


def high_entropy(text: str) -> bool:
    n = len(text)
    return -sum((count / n) * math.log2(count / n) for count in Counter(text).values()) >= 4.2


_PACKAGE_SUFFIX = re.compile(
    r"\.(?:tar\.(?:gz|xz|bz2|zst)|tgz|zip|rpm|deb|whl|jar|pkg|msi|sh|bin|exe)", re.I
)
_PACKAGE_TOKEN = re.compile(r"(?:[A-Za-z][a-z]*|[A-Z]+)[0-9]{0,3}|[0-9]{1,9}")


def _package_name(segment):
    # Word-like file names with version numbers are downloads, not tokens.
    suffix = _PACKAGE_SUFFIX.search(segment)
    if not suffix or suffix.end() != len(segment):
        return False
    tokens = re.split(r"[-_.]", segment[: suffix.start()])
    return (
        len(tokens) >= 2
        and any(token.isalpha() for token in tokens)
        and all(len(token) <= 14 and _PACKAGE_TOKEN.fullmatch(token) for token in tokens)
    )


_TEAMS_ROUTE = re.compile(r"/webhook(?:b2)?/([^/]{16,})")
_KEYWORD_HEX = re.compile(
    r"(?i)/(?:webhooks?|hooks?|tokens?|keys?|secrets?)/([0-9a-f]{32,})(?=/|$)"
)


def _random_segment(segment):
    """16 to 23 mixed-class base62 characters with no word-like run: a token, not a name."""
    return bool(
        re.fullmatch(r"[A-Za-z0-9]{16,}", segment)
        and re.search(r"[a-z]", segment)
        and re.search(r"[A-Z]", segment)
        and re.search(r"[0-9]", segment)
        and not re.search(r"[a-z]{5}", segment)
    )


def _url_credentials(match):
    path = match["path"]
    offset = match.start("path")
    host = match["host"].lower()
    route = _WEBHOOK_PATHS.get(host) or (
        _TEAMS_ROUTE if host.endswith(".webhook.office.com") else None
    )
    if route and (token := route.match(path)):
        group = next(i for i in range(1, (route.groups or 1) + 1) if token.group(i))
        return [(offset + token.start(group), offset + token.end(group), "secret field")]
    # Account and region in a conventional SQS deployment suffix are not random.
    if _SQS_HOST.fullmatch(match["host"].lower()) and (
        queue := _SQS_DEPLOYMENT_PATH.fullmatch(path)
    ):
        if len(queue[1]) < 24 or not high_entropy(queue[1]):
            return []
    found = [
        (offset + segment.start(), offset + segment.end(), "high-randomness string")
        for segment in re.finditer(r"[^/]{24,}", path)
        if high_entropy(unquote(segment.group())) and not _package_name(segment.group())
    ]
    found.extend(
        (offset + segment.start(), offset + segment.end(), "high-randomness string")
        for segment in re.finditer(r"[^/]{16,23}", path)
        if _random_segment(segment.group())
    )
    found.extend(
        (offset + hexed.start(1), offset + hexed.end(1), "high-randomness string")
        for hexed in _KEYWORD_HEX.finditer(path)
    )
    return found


def _arn_shape(match):
    # A valid account is required, plus a region unless the service is global.
    # Global services such as s3 may have neither.
    global_service = match["service"] in _GLOBAL_ARN_SERVICES
    if match["account"]:
        return bool(match["region"] or global_service)
    return global_service and not match["region"]


_NAME_SUFFIX = (
    r"(?:secret[_-](?:name|id|arn)|parameter[_-]name|param[_-]name|ssm[_-]path|key[_-]id)"
)
_NAME_FIELD = re.compile(rf"(?:[A-Za-z0-9_.-]*[_-])?{_NAME_SUFFIX}", re.I)
_NAME_KV = re.compile(
    rf"(?<![A-Za-z0-9_.-])(?P<key>[A-Za-z0-9_.-]*(?<![A-Za-z0-9]){_NAME_SUFFIX})[\"']?"
    r"[ \t]*[=:][ \t]*(?P<quote>[\"']?)(?P<value>[^\s\"',;}]+)(?P=quote)",
    re.I,
)
_NAME_VALUE = re.compile(r"/?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")
_NAME_TOKEN = re.compile(r"(?:[A-Z]?[a-z]+)+[0-9]*|[A-Z]+[0-9]*|[0-9]{1,12}")
_KMS_KEY = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|mrk-[0-9a-f]{32}")


_UUID_CREDENTIAL_FIELD = re.compile(r"(?:^|[_.-])(?:vault|role|approle)(?:[_.-]|$)", re.I)
_KEY_ID_FIELD = re.compile(r"(?:^|[_-])key[_-]id$", re.I)


def _random_resource(arn):
    return any(
        len(part) >= 24 and high_entropy(part) and not re.search(r"[a-z]{6}", part)
        for part in re.split(r"[/:]", arn["resource"])
    )


def _secret_reference(value, field=""):
    """A secret, parameter or KMS key reference: a low-entropy name, alias, key id or ARN."""
    if not value or len(value) > 256:
        return False
    if _UUID_CREDENTIAL_FIELD.search(field):
        return False
    if _KMS_KEY.fullmatch(value):
        return bool(_KEY_ID_FIELD.search(field))
    if arn := _ARN.fullmatch(value):
        return (
            arn["service"] in {"secretsmanager", "ssm", "kms"}
            and _arn_shape(arn)
            and not _arn_credential(arn)
            and not _random_resource(arn)
        )
    if value.startswith("alias/"):
        value = value[6:]
    if not _NAME_VALUE.fullmatch(value) or (len(value) >= 24 and high_entropy(value)):
        return False
    return all(_NAME_TOKEN.fullmatch(token) for token in re.split(r"[/_.-]", value) if token)


def _arn_credential(match):
    resource = match["resource"]
    candidates = []
    if tail := _ARN_TAIL.search(resource):
        candidates.append(tail.span(1))
    # Also review each separator-delimited segment, not only the tail.
    candidates.extend(segment.span() for segment in re.finditer(r"[^/:_.-]+", resource))
    for start, end in candidates:
        value = resource[start:end]
        if len(value) != 40:
            continue
        bare = patterns._AWS_SECRET_KEY.fullmatch(value)
        if bare and patterns._redact_bare_aws_secret(bare) != bare[0]:
            kind = "AWS secret access key"
        elif high_entropy(value):
            kind = "high-randomness string"
        else:
            continue
        offset = match.start("resource")
        return offset + start, offset + end, kind
    return None


def _unquote(word):
    return word[1:-1] if word[0] in "\"'" and word.endswith(word[0]) else word


def _words(body):
    words = []
    cursor = 0
    for match in _WORD.finditer(body):
        gap = body[cursor : match.start()]
        if gap.strip() or (words and not gap):
            return []
        words.append(match.group())
        cursor = match.end()
    return words if not body[cursor:].strip() else []


def _read_target(word):
    if not word.startswith("'") and _VARIABLE.fullmatch(_unquote(word)):
        return True
    url = _URL.fullmatch(_unquote(word))
    return bool(
        url
        and url["scheme"].lower() in {"http", "https"}
        and not url["suffix"]
        and not _url_credentials(url)
    )


_IMDS = "http://169.254.169.254/latest/"
_IMDS_V6 = "http://[fd00:ec2::254]/latest/"
_IMDS_TOKEN_HEADER = re.compile(r"(?i)x-aws-ec2-metadata-token:[ \t]*(\$[^\s]+)")
_IMDS_TTL_HEADER = re.compile(r"(?i)x-aws-ec2-metadata-token-ttl-seconds:[ \t]*([0-9]{1,5})")


_HEADER = re.compile(r"([A-Za-z][A-Za-z0-9-]{0,63}):[ \t]*(.+)")
_CREDENTIAL_HEADER = re.compile(
    r"(?i)authori[sz]ation|cookie|auth|token|key|secret|pass|credential|signature|session"
)
_HEADER_WORD = re.compile(r"(?:[A-Za-z]+|[0-9]+)(?:[-/.+;=*, ]+(?:[A-Za-z]+|[0-9]+))*")


_DURATION_HEADER = re.compile(
    r"(?i)-(?:ttl-seconds|ttl|seconds|timeout|max-age|length|count|retries|version)$"
)


def _plain_header(word):
    """A header whose value is a duration, a variable reference or plain words."""
    match = _HEADER.fullmatch(_unquote(word))
    if not match:
        return False
    name, value = match[1], match[2].strip()
    # A duration or count is not a credential, whatever the header name contains.
    if re.fullmatch(r"[0-9]{1,7}", value) and _DURATION_HEADER.search(name):
        return True
    if _SECRET_VALUE_CONTEXT.search(value):
        return False
    if not word.startswith("'") and _VARIABLE.fullmatch(value):
        return True
    if _CREDENTIAL_HEADER.search(name):
        return False
    if re.fullmatch(r"[0-9]{1,10}", value):
        return True
    return bool(
        len(value) <= 64
        and _HEADER_WORD.fullmatch(value)
        and not any(len(token) > 16 for token in re.split(r"[^A-Za-z0-9]+", value))
    )


_CURL_FLAGS = frozenset("fsSLIkvg")
_CURL_LONG_FLAGS = frozenset(
    "--fail --silent --verbose --show-error --location --head --insecure --globoff".split()
)
_CURL_VALUES = {
    "X": "method", "H": "header", "m": "number", "o": "output",
    "--request": "method", "--header": "header", "--max-time": "number",
    "--connect-timeout": "number", "--retry": "number", "--retry-delay": "number",
    "--retry-max-time": "number", "--url": "url", "--output": "output",
}  # fmt: skip
_WGET_FLAGS = frozenset("qvc")
_WGET_LONG_FLAGS = frozenset("--quiet --no-verbose --verbose --no-check-certificate".split())
_WGET_VALUES = {
    "O": "output", "t": "number", "T": "number",
    "--output-document": "output", "--tries": "number", "--timeout": "number",
    "--connect-timeout": "number", "--read-timeout": "number", "--header": "header",
}  # fmt: skip
_NUMBER = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,3})?")


def _fetch_options(command, args):
    """Parse curl or wget options, including combined short options like -sX PUT or -qO-.

    Returns (target, method, headers, stdout) or None for anything that is not a plain read.
    """
    flags, long_flags, values = (
        (_CURL_FLAGS, _CURL_LONG_FLAGS, _CURL_VALUES)
        if command == "curl"
        else (_WGET_FLAGS, _WGET_LONG_FLAGS, _WGET_VALUES)
    )
    target = method = None
    headers = []
    stdout = command == "curl"
    args = iter(args)

    def take(kind, value):
        nonlocal target, method, stdout
        plain = _unquote(value)
        if kind == "method" and method is None:
            method = plain
        elif kind == "header":
            headers.append(value)
        elif kind == "number":
            return bool(_NUMBER.fullmatch(plain))
        elif kind == "output":
            if plain == "-":
                stdout = True
            elif command == "curl":
                stdout = False
            if plain != "-" and plain != "/dev/null" and not _path(value):
                return False
            stdout = stdout or plain == "-"
        elif kind == "url":
            if target or not _read_target(value):
                return False
            target = plain
        else:
            return False
        return bool(value)

    for arg in args:
        if arg.startswith("--") and len(arg) > 2:
            name, equals, inline = arg.partition("=")
            if name in long_flags and not equals:
                continue
            kind = values.get(name)
            value = inline if equals else next(args, "")
            if kind is None or not take(kind, value):
                return None
        elif arg.startswith("-") and len(arg) > 1 and arg[1:2] not in "\"'":
            cluster = arg[1:]
            for position, flag in enumerate(cluster):
                if flag in flags:
                    continue
                kind = values.get(flag)
                value = cluster[position + 1 :] or next(args, "")
                if kind is None or not take(kind, value):
                    return None
                break
        else:
            if not arg or target or not _read_target(arg):
                return None
            target = _unquote(arg)
    return (target, method, headers, stdout) if target else None


def _http_fetch(command, args):
    parsed = _fetch_options(command, args)
    if not parsed:
        return False
    target, method, headers, stdout = parsed
    if not stdout:
        return False
    metadata = target.startswith((_IMDS, _IMDS_V6))
    if method not in {None, "GET", "HEAD", "POST", "PUT"}:
        return False
    for header in headers:
        if not header:
            return False
        if token := _IMDS_TOKEN_HEADER.fullmatch(_unquote(header)):
            if not metadata or header.startswith("'") or not _VARIABLE.fullmatch(token[1]):
                return False
        elif not _plain_header(header):
            return False
    return True


def _path(word, *, resource=False):
    value = _unquote(word)
    # AWS names may be relative hierarchical paths; cat needs an explicit path.
    root = r"(?:\.{0,2}|[a-zA-Z0-9_.-]+)" if resource else r"\.{0,2}"
    return bool(
        re.fullmatch(rf"{root}/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*", value)
        and not any(len(part) >= 24 and high_entropy(part) for part in value.split("/"))
    )


_AWS_FETCH = {
    ("ssm", "get-parameter"): ("--name", {"Parameter", "Parameter.Value"}),
    ("ssm", "get-parameters"): ("--names", {"Parameters", "Parameters[0].Value"}),
    ("secretsmanager", "get-secret-value"): ("--secret-id", {"SecretString", "SecretBinary"}),
}


def _aws_fetch(args):
    spec = _AWS_FETCH.get(tuple(args[:2]))
    if not spec:
        return False
    resource_option, queries = spec
    args = iter(args[2:])
    has_resource = False
    for option in args:
        if option in {"--with-decryption", "--no-cli-pager"}:
            continue
        word = next(args, "")
        if not word:
            return False
        value = _unquote(word)
        if option == resource_option and not has_resource:
            arn = _ARN.fullmatch(value)
            if not (
                _path(word, resource=True)
                or (not word.startswith("'") and _VARIABLE.fullmatch(value))
                or (
                    arn and arn["service"] in {"ssm", "secretsmanager"} and not _arn_credential(arn)
                )
            ):
                return False
            has_resource = True
        elif option == "--query" and value in queries:
            continue
        elif option == "--output" and value in {"text", "json"}:
            continue
        else:
            return False
    return has_resource


def _safe_fetch(body):
    body = re.sub(r"\\\r?\n", " ", body)
    body = re.sub(r"[ \t]+2>(?:/dev/null|&1)[ \t]*$", "", body)
    words = _words(body)
    if not words:
        return False
    command, *args = words
    if command in {"curl", "wget"}:
        return _http_fetch(command, args)
    if command == "cat":
        if args[:1] == ["--"]:
            args = args[1:]
        return len(args) == 1 and _path(args[0])
    if command == "aws":
        return _aws_fetch(args)
    return command in {"ec2metadata", "ec2-metadata", "refresh_token"} and not args


def _literal_regions(text):
    """Bodies of quoted heredocs: the shell does not expand anything inside them."""
    regions = []
    position = 0
    while opener := _QUOTED_HEREDOC.search(text, position):
        delimiter = next(group for group in opener.groups() if group)
        closer = re.compile(rf"(?m)^[ \t]*{re.escape(delimiter)}[ \t]*$").search(text, opener.end())
        stop = closer.start() if closer else len(text)
        regions.append((opener.end(), stop))
        position = max(stop, opener.end())
    return regions


def _structured_value(text, start):
    """True for the value of a YAML or JSON pair, which no shell ever expands."""
    before = text[max(0, start - 1) : start]
    if before not in {":", " ", "\t", '"', "'"}:
        return False
    line = text.rfind("\n", 0, start) + 1
    if start - line <= 160 and _YAML_KEY.fullmatch(text, line, start):
        return True
    return bool(_JSON_KEY.search(text, max(line, start - 160), start))


class ConfigurationReferences:
    def __init__(self, text, field, *, script):
        self.text = text
        self.script = script
        self.name_field = bool(_NAME_FIELD.fullmatch(field))
        self.hinted = bool(
            _FIELD_HINT.fullmatch(field)
            or _COMPOUND_HINT.fullmatch(field)
            or self.name_field
            or _review_name(field)
            or (_URLISH_FIELD.fullmatch(field) and _secret_token(text.strip().strip("\"'")))
        )
        self.name_spans = []
        self.name_literals = []
        for named in _NAME_KV.finditer(text):
            value = named["value"]
            pad = len(named["quote"])
            if _secret_reference(value, named["key"]):
                self.name_spans.append((named.start("value") - pad, named.end("value") + pad))
            elif not value.startswith(("$", "`")):
                self.name_literals.append((named.start("value"), named.end("value")))
        self.variables = self._variables(text, script)
        self.fetches = []
        self.unsafe = {}
        for command in _COMMAND.finditer(text):
            if _safe_fetch(
                command.group()[2:-1] if command.group()[0] == "$" else command.group()[1:-1]
            ):
                self.fetches.append(command.span())
            else:
                self.unsafe[command.start()] = command.end()
        self.identifiers = []
        self.arn_spans = []
        self.secret_names = []
        self.extra = []
        suffix = _IDENTIFIER_SUFFIX.search(field)
        suffix = suffix[1].lower() if suffix else None
        left = len(text) - len(text.lstrip())
        right = len(text.rstrip())
        if right - left >= 2 and text[left] in "\"'" and text[left] == text[right - 1]:
            left, right = left + 1, right - 1
        secret_starts = {m.end() for m in _SECRET_VALUE_CONTEXT.finditer(text)}
        for match in _URL.finditer(text):
            unsafe = _url_credentials(match)
            self.extra.extend(unsafe)
            if (
                not unsafe
                and not self.hinted
                and suffix not in {"arn", "id", "region"}
                and match.start() not in secret_starts
                and not match["suffix"]
                and match["scheme"].lower() in _URL_SCHEMES
            ):
                self.identifiers.append(match.span())
        for match in _ARN.finditer(text):
            tail = _arn_credential(match)
            if tail:
                self.extra.append(tail)
            # Keep a canonical Secrets Manager reference in the conventional SECRET_ARN field.
            secret_ref = (
                field.upper() == "SECRET_ARN"
                and match["service"] == "secretsmanager"
                and match["resource"].startswith("secret:")
            )
            if (
                not tail
                and _arn_shape(match)
                and match.start() not in secret_starts
                and suffix in {None, "arn", "queue", "topic"}
                and (not self.hinted or secret_ref)
            ):
                self.arn_spans.append(match.span())
                if match["service"] == "secretsmanager" and match["resource"].startswith("secret:"):
                    self.secret_names.append(
                        (match.start("resource") + len("secret:"), match.end())
                    )
        for match in _AWS_ID.finditer(text):
            # Keep the existing typed network identifier reference, not arbitrary token values.
            network_id = field.upper() == "NETWORK_TOKEN" and match.group().startswith("vpc-")
            if (not self.hinted or network_id) and suffix in {None, "id"}:
                self.identifiers.append(match.span())
        self.name_values = []
        if self.name_field and _secret_reference(text[left:right], field):
            self.identifiers.append((left, right))
            self.name_values.append((left, right))
        if not self.hinted:
            value = text[left:right]
            region = suffix == "region" and re.fullmatch(_REGION, value)
            bucket = (
                _BUCKET_FIELD.fullmatch(field)
                and 3 <= len(value) <= 63
                and _BUCKET_NAME.fullmatch(value)
            )
            if region or bucket:
                self.identifiers.append((left, right))
        if field.upper() == "PWD" and _path(text[left:right]):
            self.identifiers.append((left, right))
        self._command_line_credentials()
        self._userinfo_credentials()
        self._review_assignments()
        for match in _HINTED_KV.finditer(text):
            if (
                match["quote"]
                and not any(left <= match.end() < right for left, right in self.fetches)
                and (glued := _GLUED_LITERAL.match(text, match.end()))
            ):
                # A literal glued after the closing quote is part of the same shell word.
                self.extra.append((match.end(), glued.end(), "secret field"))
            start, end = match.span("quoted" if match["quote"] else "plain")
            key = text[match.start() : start].strip("\"' \t=:")
            if (
                start < end
                and (start in self.unsafe or _COMPOUND_HINT.fullmatch(key) or match["quote"])
                and not any(left <= match.start() < right for left, right in self.fetches)
                and not self._reference_value(start, end, match["quote"])
                and not self.ignores(start, end, "secret field", "compound")
            ):
                self.extra.append((start, self.extend(start, end), "secret field"))
        self.extra.extend((a, b, "secret field") for a, b in self.name_literals)
        self.scalar = (left, right) in (
            *self.variables,
            *self.fetches,
            *self.identifiers,
            *self.arn_spans,
        )

    @staticmethod
    def _variables(text, script):
        regions = _literal_regions(text)
        spans = []
        for match in _VARIABLE.finditer(text):
            start = match.start()
            if not _UPPER_VARIABLE.fullmatch(match.group()):
                # Lower and mixed case names are references only where a shell expands them.
                if not script:
                    continue
                if (
                    text[start - 1 : start] == "'"
                    or any(left <= start < right for left, right in regions)
                    or _structured_value(text, start)
                ):
                    continue
            spans.append(match.span())
        return spans

    def _reference_value(self, start, end, quote):
        """The whole value is a variable, a validated fetch, or a default that is one."""
        value = self.text[start:end]
        if not value:
            return True
        if quote == "'":
            return False
        if (start, end) in self.variables or (start, end) in self.fetches:
            return True
        default = _DEFAULT_EXPANSION.fullmatch(value)
        return bool(
            self.script
            and default
            and (not default["text"] or _BARE_REFERENCE.fullmatch(default["text"]))
        )

    def _command_line_credentials(self):
        scan = re.sub(r"\\\r?\n", lambda match: " " * len(match.group()), self.text)
        for line in re.finditer(r"[^\r\n]+", scan):
            command = _COMMAND_WORD.search(scan, line.start(), line.end())
            if not command:
                continue
            for regex in (_CLI_USER, _CLI_PASSWORD):
                for match in regex.finditer(scan, command.start(), line.end()):
                    group = next(name for name in ("dq", "sq", "bare") if match[name] is not None)
                    self.extra.append((match.start(group), match.end(group), "secret field"))

    def _userinfo_credentials(self):
        for match in _USERINFO.finditer(self.text):
            info = match["info"]
            user, colon, password = info.partition(":")
            if colon and user:
                continue  # user:password is already reviewed by the URL userinfo rule
            secret = password if colon else info
            if _BARE_REFERENCE.fullmatch(secret) or not secret:
                continue
            if not colon and not (_secret_token(secret) or re.fullmatch(r"[0-9a-f]{32,}", secret)):
                continue  # a bare user name such as git@ is not a credential
            start = match.start("info") + (len(user) + 1 if colon else 0)
            self.extra.append((start, start + len(secret), "secret field"))

    def _review_assignments(self):
        for match in _ASSIGN.finditer(self.text):
            self._review_pair(match)
            quote = '"' if match["dq"] is not None else "'" if match["sq"] is not None else ""
            group = "dq" if quote == '"' else "sq" if quote else "plain"
            start, end = match.span(group)
            # Environment=NAME=value, Environment="A=1 NAME=value": review the inner pairs.
            limit = end if quote else len(self.text)
            for word in _INNER_WORD.finditer(self.text, start, end):
                cursor = word.start()
                for _ in range(4):
                    inner = _INNER.match(self.text, cursor, limit)
                    if not inner:
                        break
                    self._review_pair(inner)
                    kind = (
                        "dq"
                        if inner["dq"] is not None
                        else "sq"
                        if inner["sq"] is not None
                        else "plain"
                    )
                    cursor = inner.start(kind)
                    if "=" not in (inner[kind] or ""):
                        break

    def _review_pair(self, match):
        key = match["key"]
        bucket = (
            _BUCKET_FIELD.fullmatch(key)
            and not _FIELD_HINT.fullmatch(key)
            and not _COMPOUND_HINT.fullmatch(key)
        )
        quote = '"' if match["dq"] is not None else "'" if match["sq"] is not None else ""
        group = "dq" if quote == '"' else "sq" if quote else "plain"
        start, end = match.span(group)
        value = self.text[start:end]
        if bucket and 3 <= len(value) <= 63 and _BUCKET_NAME.fullmatch(value):
            self.identifiers.append((start, end))
            return
        review = _review_name(key) and not _FIELD_HINT.fullmatch(key)
        urlish = _URLISH_FIELD.fullmatch(key)
        if not (review or urlish):
            return
        minimum = 4 if _SHORT_VALUE_NAME.fullmatch(key) else 6
        if (
            start >= end
            or any(left <= match.start() < right for left, right in self.fetches)
            or self._reference_value(start, end, quote)
            or self.ignores(start, end, "secret field", "compound")
            or (urlish and not _secret_token(value))
            or (review and not quote and len(value) < minimum)
            or (review and not quote and value.lower() in _LITERAL_WORDS)
            or (review and value.count("/") >= 2 and _path(value))
        ):
            return
        self.extra.append((start, self.extend(start, end), "secret field"))

    def extend(self, start, end):
        # A scalar regex can stop at the first space in an unsafe substitution.
        opener = start + 1 if self.text[start : start + 1] in {'"', "'"} else start
        return max(end, self.unsafe.get(opener, end))

    def ignores(self, start, end, kind, mode):
        if kind == "secret field" and self.text[start:end] in {"-", "=", "+", "?"}:
            # In ${NAME:-text} the name is a parameter, not a key: the whole expansion is reviewed.
            if re.search(r"\$\{[A-Za-z_]\w*:$", self.text[max(0, start - 80) : start]):
                return True
        if (kind == "secret field" or mode in {"entropy", "aws_secret", "assignment"}) and any(
            left <= start < end <= right for left, right in (*self.name_spans, *self.name_values)
        ):
            return True
        # A fetch substitution was validated as a whole; its quoted parts are not values.
        if (kind == "secret field" or mode == "assignment") and any(
            left <= start < end <= right for left, right in self.fetches
        ):
            return True
        if kind == "secret field" and (start, end) in self.secret_names:
            return True
        if mode in {"entropy", "aws_secret"} and any(
            left <= start < end <= right for left, right in self.identifiers
        ):
            return True
        # A valid ARN skips the entropy rule only; its segments keep the secret-key rules.
        if mode == "entropy" and any(
            left <= start < end <= right for left, right in self.arn_spans
        ):
            return True
        if kind in {"secret field", "authorization value"} or mode == "assignment":
            spans = (
                self.variables
                if kind == "authorization value"
                else (*self.variables, *self.fetches)
            )
            for left, right in spans:
                quote = self.text[left - 1 : left] if left else ""
                if quote in {'"', "'"}:
                    if (
                        start in (left - 1, left)
                        and end <= right + 1
                        and self.text.startswith(quote, right)
                        and _QUOTED_END.match(self.text, right + 1)
                    ):
                        return True
                elif start == left and end <= right:
                    return True
        return mode == "entropy" and any(
            left < start < end <= right for left, right in self.variables
        )
