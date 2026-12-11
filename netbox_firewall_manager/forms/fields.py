from django import forms
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from ..utils import format_port_ranges, parse_port_ranges

__all__ = ('PortRangesField',)

PORTS_HELP_TEXT = mark_safe(
    _(
        'Ports and port ranges separated by commas, for example <code>80, 443, 8000-8100</code>. '
        'Patterns are expanded: <code>6[1-3]00</code> gives 6100, 6200 and 6300.'
    )
)


class PortRangesField(forms.CharField):
    """
    A list of ports and port ranges with patterns, stored as a list of
    NumericRanges (ArrayField of IntegerRangeField).
    """

    def __init__(self, *args, help_text=PORTS_HELP_TEXT, **kwargs):
        kwargs.setdefault('required', False)
        super().__init__(*args, help_text=help_text, **kwargs)

    def prepare_value(self, value):
        if value is None or isinstance(value, str):
            return value
        return format_port_ranges(value)

    def to_python(self, value):
        value = super().to_python(value)
        if not value:
            return None
        return parse_port_ranges(value) or None
