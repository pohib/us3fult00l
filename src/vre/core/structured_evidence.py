"""Bounded allowlist for structured security metadata imported from scanners."""


_STRUCTURED_SECURITY_KEYS = frozenset({
    "certificatevalidationenabled",
    "tlsverificationenabled",
    "hostnameverificationenabled",
    "databasetlsenabled",
    "databasesslenabled",
    "dbtlsenabled",
    "dbsslenabled",
    "wirelesssecurity",
    "wifisecurity",
    "wificipher",
    "wpacipher",
    "containerprivileged",
    "privilegedcontainer",
    "privileged",
    "allowprivilegeescalation",
    "publicaccess",
    "publiclyaccessible",
    "anonymousaccess",
    "allowpublicaccess",
    "defaultcredentials",
    "usesdefaultcredentials",
    "factorycredentialsenabled",
    "androidexported",
    "exportedcomponent",
    "managementauthenticationrequired",
    "apiauthenticationrequired",
    "iamwildcardpermissions",
    "wildcardrbacpermissions",
    "clusteradminbinding",
    "unquotedservicepath",
    "weakpasswordpolicy",
    "passwordcomplexityenforced",
    "untrusteddeserialization",
    "untrustedinputinsqlquery",
    "objectlevelauthorizationenforced",
    "protectedresourceauthorizationrequired",
    "weakkeylength",
})


def extract_structured_security_metadata(value: object) -> dict[str, object]:
    """Retain only known scalar security indicators with strict depth/size bounds."""
    budget = 128

    def filter_value(item: object, depth: int) -> object:
        nonlocal budget
        if depth > 5 or budget <= 0:
            return None
        if isinstance(item, dict):
            result: dict[str, object] = {}
            for index, (key, child) in enumerate(item.items()):
                if index >= 64:
                    break
                if budget <= 0:
                    break
                budget -= 1
                key_text = str(key)[:96]
                normalized_key = "".join(
                    character for character in key_text.casefold()
                    if character.isalnum()
                )
                if normalized_key in _STRUCTURED_SECURITY_KEYS:
                    if isinstance(child, bool | int | float):
                        result[key_text] = child
                    elif isinstance(child, str) and child.strip():
                        result[key_text] = child.strip()[:64]
                    continue
                if isinstance(child, (dict, list)):
                    nested = filter_value(child, depth + 1)
                    if nested not in (None, {}, []):
                        result[key_text] = nested
            return result
        if isinstance(item, list):
            result_list = []
            for index, child in enumerate(item):
                if index >= 32:
                    break
                if budget <= 0:
                    break
                if isinstance(child, (dict, list)):
                    nested = filter_value(child, depth + 1)
                    if nested not in (None, {}, []):
                        result_list.append(nested)
            return result_list
        return None

    filtered = filter_value(value, 0)
    return filtered if isinstance(filtered, dict) else {}
