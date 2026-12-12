"""Source contexts that describe example credentials and UI copy."""

HINT_FIELDS = {
    "placeholder",
    "defaultvalue",
    "label",
    "arialabel",
    "helpertext",
    "helptext",
    "description",
    "hint",
    "tooltip",
}
TRANSLATION_CALLS = {"t", "_", "gettext", "ngettext", "translate", "formatmessage"}


def is_hint_field(name: str) -> bool:
    return name.lower().replace("-", "").replace("_", "") in HINT_FIELDS
