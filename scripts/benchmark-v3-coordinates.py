"""Explicit lossless source-coordinate conversion for benchmark V3."""
import argparse,json,pathlib

def lines(text):
    # Physical LF-delimited lines; CR is preserved as a code point.
    s=0
    for i,c in enumerate(text):
        if c=='\n':yield s,i; s=i+1
    yield s,len(text)

def from_line_col(text,line,column,unit='codepoint'):
    if type(line) is not int or type(column) is not int or line<1 or column<0:raise ValueError('invalid location')
    ranges=list(lines(text))
    if line>len(ranges):raise ValueError('line out of source')
    start,end=ranges[line-1]; s=text[start:end]
    if unit=='codepoint':
        if column>len(s):raise ValueError('column outside line')
        return start+column
    if unit not in ('utf8','utf16'):raise ValueError('unknown coordinate unit')
    n=0
    for i,ch in enumerate(s):
        if column==n:return start+i
        n+=len(ch.encode('utf-8' if unit=='utf8' else 'utf-16-le'))//(2 if unit=='utf16' else 1)
        if column<n:raise ValueError('column within encoded character')
    if column==n:return end
    raise ValueError('column outside line')

def to_line_col(text,offset,unit='codepoint'):
    if type(offset) is not int or not 0<=offset<=len(text):raise ValueError('offset outside source')
    line=text.count('\n',0,offset)+1; start=text.rfind('\n',0,offset)+1; prefix=text[start:offset]
    if unit=='codepoint':return line,len(prefix)
    if unit not in ('utf8','utf16'):raise ValueError('unknown coordinate unit')
    return line,len(prefix.encode('utf-8' if unit=='utf8' else 'utf-16-le'))//(2 if unit=='utf16' else 1)

def test():
    cases={
       'unicode':'é😀a(x)', 'crlf':'x\r\n\tfoo()\r\n', 'bom':'\ufeffx(1)', 'tab':'\tfoo()\tbar()',
       'nested':'a(b(c()))', 'multiline':'f(\n  g(),\n)', 'decorator':'@decorate(é)\ndef f(): pass\n',
       'optional':'crypto?.subtle?.sign(x)', 'repeated':'x(); x();', 'combining':'e\u0301()\n', 'empty':'', 'newline':'\n'}
    result={}
    for name,s in cases.items():
        for i in range(len(s)+1):
            for unit in ('codepoint','utf8','utf16'):
                assert from_line_col(s,*to_line_col(s,i,unit),unit)==i,(name,i,unit)
        result[name]='pass'
    for name, args in [('mid-utf8',('é',1,1,'utf8')),('mid-utf16',('😀',1,1,'utf16')),('wrong-line',('x',2,0,'codepoint')),('wrong-column',('x',1,2,'codepoint')),('negative',('x',1,-1,'codepoint'))]:
        try:from_line_col(*args)
        except ValueError:result[name]='pass'
        else:raise AssertionError(name)
    return result
if __name__=='__main__':print(json.dumps(test(),sort_keys=True))
