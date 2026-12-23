"""Versioned coordinate policy. Display identity and analyzer anchor are distinct."""
VERSION="closure-location-1"
def normalize_position(source,line,column,encoding="utf16"):
    if type(source)is not str or type(line)is not int or type(column)is not int or line<1 or column<1:raise ValueError("invalid coordinate")
    # Scanner logical lines use LF and CRLF; do not silently normalize other
    # Unicode separators into additional source lines.
    rows=source.replace("\r\n","\n").split("\n")
    if line>len(rows):raise ValueError("invalid coordinate")
    text=rows[line-1];offset=column-1
    if encoding=="utf8-byte":
        b=text.encode("utf8")
        if offset>len(b):raise ValueError("invalid coordinate")
        try:prefix=b[:offset].decode("utf8","strict")
        except UnicodeDecodeError as e:raise ValueError("unaligned coordinate") from e
    elif encoding=="codepoint":
        if offset>len(text):raise ValueError("invalid coordinate")
        prefix=text[:offset]
    elif encoding=="utf16":
        b=text.encode("utf-16-le")
        if offset*2>len(b):raise ValueError("invalid coordinate")
        try:prefix=b[:offset*2].decode("utf-16-le","strict")
        except UnicodeDecodeError as e:raise ValueError("unaligned coordinate") from e
    else:raise ValueError("invalid coordinate encoding")
    return {"line":line,"column":len(prefix.encode("utf-16-le"))//2+1}
def location_pair(source,display,anchor=None,anchor_encoding="utf16"):
    d=normalize_position(source,display["line"],display["column"],"utf16")
    a=normalize_position(source,anchor["line"],anchor["column"],anchor_encoding) if anchor is not None else None
    return {"version":VERSION,"display":d,"anchor":a,"same":d==a if a is not None else None,"identityPolicy":"preserve-legacy-display"}
