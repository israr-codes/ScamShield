import ipaddress
import re
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit

from app.validation import Indicator

SUSPICIOUS_TLDS = {"click", "top", "xyz"}
BRAND_DOMAINS = {
    "amazon": "amazon.com",
    "apple": "apple.com",
    "facebook": "facebook.com",
    "google": "google.com",
    "instagram": "instagram.com",
    "microsoft": "microsoft.com",
    "netflix": "netflix.com",
    "paypal": "paypal.com",
}
SUSPICIOUS_PATH_WORDS = {
    "account",
    "billing",
    "checkout",
    "login",
    "password",
    "payment",
    "signin",
    "verify",
    "verification",
}
REDIRECT_PARAMETERS = {
    "continue",
    "destination",
    "next",
    "redirect",
    "redirect_url",
    "return",
    "target",
    "url",
}
CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "ɑ": "a",
        "α": "a",
        "в": "b",
        "с": "c",
        "ϲ": "c",
        "ԁ": "d",
        "е": "e",
        "ε": "e",
        "һ": "h",
        "і": "i",
        "ι": "i",
        "ј": "j",
        "к": "k",
        "κ": "k",
        "м": "m",
        "о": "o",
        "ο": "o",
        "р": "p",
        "ρ": "p",
        "ѕ": "s",
        "т": "t",
        "τ": "t",
        "х": "x",
        "χ": "x",
        "у": "y",
        "ӏ": "l",
        "ⅼ": "l",
    }
)


def _decode_label(label: str) -> str:
    if not label.startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except UnicodeError:
        return label


def _brand_token(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value).casefold().translate(CONFUSABLES)
    return "".join(character for character in normalized if character.isalnum())


def _edit_distance(first: str, second: str, limit: int = 1) -> int:
    if abs(len(first) - len(second)) > limit:
        return limit + 1
    previous = list(range(len(second) + 1))
    for row, first_character in enumerate(first, start=1):
        current = [row]
        for column, second_character in enumerate(second, start=1):
            current.append(
                min(
                    current[column - 1] + 1,
                    previous[column] + 1,
                    previous[column - 1] + (first_character != second_character),
                )
            )
        if min(current) > limit:
            return limit + 1
        previous = current
    return previous[-1]


def _decode_url_component(value: str) -> str:
    decoded = value
    for _ in range(2):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    return decoded


def _scripts(value: str) -> set[str]:
    scripts = set()
    for character in value:
        if not character.isalpha():
            continue
        name = unicodedata.name(character, "")
        for script in ("LATIN", "CYRILLIC", "GREEK"):
            if script in name:
                scripts.add(script)
                break
    return scripts


def analyze_url(indicator: Indicator) -> dict:
    parsed = urlsplit(indicator.value)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    labels = hostname.split(".") if hostname else []
    unicode_labels = [_decode_label(label) for label in labels]
    findings: list[dict[str, str | int]] = []

    def add(category: str, severity: str, points: int, explanation: str) -> None:
        findings.append(
            {
                "category": category,
                "severity": severity,
                "points": points,
                "explanation": explanation,
            }
        )

    if parsed.scheme.lower() != "https":
        add("missing_https", "low", 8, "The URL uses HTTP rather than encrypted HTTPS.")
    if parsed.port not in {None, 80, 443}:
        add("nonstandard_port", "low", 5, "The URL uses a non-standard web port.")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        add("raw_ip_host", "medium", 12, "The URL uses a raw IP address instead of a hostname.")

    if labels and labels[-1] in SUSPICIOUS_TLDS:
        add(
            "suspicious_tld",
            "low",
            8,
            f"The hostname uses the .{labels[-1]} top-level domain, which is sometimes abused.",
        )

    if len(labels) > 4:
        add(
            "excessive_subdomains",
            "low",
            8,
            "The hostname contains an unusually large number of subdomain labels.",
        )

    is_punycode = any(label.startswith("xn--") for label in labels)
    brand_tokens = {
        token
        for label in unicode_labels
        for token in re.findall(r"[^\W_]+", label, flags=re.UNICODE)
    }
    normalized_brand_tokens = {_brand_token(token) for token in brand_tokens}
    confusable_brand = next(
        (
            brand
            for brand in BRAND_DOMAINS
            if brand in normalized_brand_tokens
            and any(_brand_token(label) == brand and any(ord(char) > 127 for char in label) for label in unicode_labels)
        ),
        None,
    )
    mixed_script_hostname = any(
        len(_scripts(label)) > 1 for label in unicode_labels
    )

    if confusable_brand or mixed_script_hostname:
        explanation = (
            "The punycode hostname decodes to Unicode characters that resemble Latin letters."
            if is_punycode
            else "The hostname contains Unicode characters that resemble Latin letters or mix writing systems."
        )
        add(
            "unicode_homoglyph",
            "medium",
            16,
            explanation,
        )
    elif is_punycode:
        add(
            "punycode_hostname",
            "medium",
            12,
            "The hostname contains a punycode label; inspect its decoded characters carefully.",
        )

    for brand, official_domain in BRAND_DOMAINS.items():
        if hostname == official_domain or hostname.endswith(f".{official_domain}"):
            continue
        if confusable_brand == brand:
            break
        if brand in normalized_brand_tokens:
            add(
                "brand_impersonation_pattern",
                "medium",
                10,
                f"The hostname includes the {brand.title()} brand name outside its official domain.",
            )
            break
        if any(
            _edit_distance(brand, token, 1) == 1
            for token in normalized_brand_tokens
            if len(token) >= 4
        ):
            add(
                "brand_typosquatting_pattern",
                "medium",
                12,
                f"A hostname label resembles the {brand.title()} brand name but is not its official domain.",
            )
            break

    for brand, official_domain in BRAND_DOMAINS.items():
        official_labels = official_domain.split(".")
        for index in range(len(labels) - len(official_labels) + 1):
            if labels[index : index + len(official_labels)] == official_labels and not (
                hostname == official_domain or hostname.endswith(f".{official_domain}")
            ):
                add(
                    "misleading_hostname_structure",
                    "medium",
                    8,
                    f"The hostname places {brand.title()}'s domain text before a different registered domain.",
                )
                break
        else:
            continue
        break

    raw_path_query = f"{parsed.path}?{parsed.query}"
    decoded_path = _decode_url_component(parsed.path).lower()
    decoded_query = _decode_url_component(parsed.query)
    query_pairs = parse_qsl(decoded_query, keep_blank_values=True)
    path_tokens = set(re.findall(r"[a-z0-9]+", decoded_path))
    query_tokens = {
        token
        for key, value in query_pairs
        for token in re.findall(r"[a-z0-9]+", f"{key} {value}".lower())
    }
    if path_tokens.intersection(SUSPICIOUS_PATH_WORDS) or query_tokens.intersection(
        SUSPICIOUS_PATH_WORDS
    ):
        add(
            "sensitive_action_path",
            "low",
            6,
            "The URL path includes account, login, verification, or payment wording.",
        )

    if any(key.lower() in REDIRECT_PARAMETERS for key, _value in query_pairs):
        add(
            "redirect_parameter",
            "low",
            4,
            "The URL includes a parameter that may direct users to another destination.",
        )

    if any(ord(character) > 127 for character in f"{parsed.path}{parsed.query}"):
        add(
            "unicode_url_content",
            "low",
            5,
            "The URL path or query contains non-ASCII characters that may be visually ambiguous.",
        )
    if re.search(r"%(?![0-9a-fA-F]{2})", raw_path_query):
        add(
            "malformed_percent_encoding",
            "low",
            5,
            "The URL contains malformed percent-encoding.",
        )
    elif re.search(r"%25(?:2f|5c|40|2e)", raw_path_query, flags=re.IGNORECASE):
        add(
            "double_url_encoding",
            "low",
            6,
            "The URL contains repeatedly encoded structural characters that can obscure its destination or path.",
        )
    elif re.search(r"%(?:2f|5c|40)", raw_path_query, flags=re.IGNORECASE):
        add(
            "encoded_url_structure",
            "low",
            3,
            "The URL encodes a slash, backslash, or at-sign that may make its structure harder to inspect.",
        )

    if len(hostname) > 0 and sum(character == "-" for character in hostname) >= 3:
        add(
            "hyphenated_hostname",
            "low",
            5,
            "The hostname contains several hyphens, a pattern sometimes used in deceptive domains.",
        )

    if len(indicator.value) > 180:
        add(
            "long_url",
            "low",
            4,
            "The URL is unusually long, which can make its destination and intent harder to inspect.",
        )

    return {"score": min(sum(int(item["points"]) for item in findings), 30), "findings": findings}
