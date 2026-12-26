// Scanner-owned, development parser. Requires a genuine Go toolchain.
// Parse target bytes as data only. No go/types, importer, target build or execution.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxFile = 256 * 1024
	maxTotal = 2 * 1024 * 1024
	maxFiles = 64
	maxRows = 2048
	maxNodes = 50000
	maxOutput = 2 * 1024 * 1024
	maxLine = (maxFile+2)/3*4 + 128
)

type inputFile struct { Ordinal int; SHA string; Raw []byte }
type position struct {
	Line int `json:"line"`
	Column int `json:"column"`
	ByteOffset int `json:"byteOffset"`
}
type observation struct {
	Start position `json:"start"`
	End position `json:"end"`
	Family string `json:"family"`
	API string `json:"api"`
	Role string `json:"role"`
	Certainty string `json:"certainty"`
	Evidence string `json:"evidence"`
	Context string `json:"context"`
	Configuration map[string]string `json:"configuration"`
}
type fileResult struct {
	Ordinal int `json:"ordinal"`
	SHA string `json:"sha256"`
	Status string `json:"status"`
	Reasons []string `json:"reasonCodes"`
	Observations []observation `json:"observations"`
}
type response struct {
	Version int `json:"version"`
	Status string `json:"status"`
	Files []fileResult `json:"files"`
}
type rule struct { family, role string }

var known = map[string]bool{
	"crypto/tls":true, "crypto/x509":true, "crypto/rsa":true,
	"crypto/ecdsa":true, "crypto/ed25519":true, "crypto/aes":true,
	"crypto/cipher":true, "crypto/hmac":true, "crypto/sha256":true,
	"crypto/sha512":true, "crypto/rand":true, "math/rand":true,
}
var calls = map[string]rule{
	"crypto/tls.Dial":{"TLS","connection-source-call"},
	"crypto/tls.DialWithDialer":{"TLS","connection-source-call"},
	"crypto/tls.Client":{"TLS","client-configuration"},
	"crypto/tls.Server":{"TLS","server-configuration"},
	"crypto/tls.Listen":{"TLS","connection-source-call"},
	"crypto/x509.ParseCertificate":{"x509","parse-certificate"},
	"crypto/x509.NewCertPool":{"x509","certificate-pool"},
	"crypto/x509.SystemCertPool":{"x509","certificate-pool"},
	"crypto/rsa.GenerateKey":{"RSA","key-generation"},
	"crypto/ecdsa.GenerateKey":{"ECDSA","key-generation"},
	"crypto/ed25519.GenerateKey":{"Ed25519","key-generation"},
	"crypto/aes.NewCipher":{"AES","factory"},
	"crypto/cipher.NewGCM":{"AEAD","factory"},
	"crypto/hmac.New":{"HMAC","factory"},
	"crypto/sha256.New":{"SHA-256","factory"},
	"crypto/sha256.Sum256":{"SHA-256","digest"},
	"crypto/sha512.New":{"SHA-512","factory"},
	"crypto/sha512.Sum512":{"SHA-512","digest"},
	"crypto/rand.Read":{"crypto-rand","random-bytes"},
	"crypto/rand.Int":{"crypto-rand","random-integer"},
	"math/rand.Read":{"math-rand","noncrypto-random"},
	"math/rand.Int":{"math-rand","noncrypto-random"},
}
func readLine(reader *bufio.Reader, limit int) (string,error) {
	raw,err:=reader.ReadSlice('\n')
	if err!=nil || len(raw)>limit || len(raw)==0 {return "",errors.New("invalid-request")}
	raw=raw[:len(raw)-1]
	for _,b:=range raw {if b>127 || b=='\r' {return "",errors.New("invalid-request")}}
	return string(raw),nil
}
func count(s string, max int) (int,error) {
	n,err:=strconv.Atoi(s)
	if err!=nil || n<0 || strconv.Itoa(n)!=s {return 0,errors.New("invalid-request")}
	if n>max {return 0,errors.New("size-limit")}
	return n,nil
}
func request(r io.Reader) ([]inputFile,error) {
	reader:=bufio.NewReaderSize(r,maxLine+1)
	h,err:=readLine(reader,128);if err!=nil{return nil,err}
	header:=strings.Split(h,"\t");if len(header)!=2{return nil,errors.New("invalid-request")}
	if header[0]!="QSGO/1" {return nil,errors.New("unsupported-protocol")}
	n,err:=count(header[1],maxFiles);if err!=nil{return nil,err};if n==0{return nil,errors.New("invalid-request")}
	files:=make([]inputFile,0,n);total:=0
	for i:=1;i<=n;i++ {
		line,err:=readLine(reader,maxLine);if err!=nil{return nil,err}
		fields:=strings.Split(line,"\t");if len(fields)!=4||fields[0]!="F"{return nil,errors.New("invalid-request")}
		ordinal,err:=count(fields[1],maxFiles);if err!=nil||ordinal!=i{return nil,errors.New("invalid-request")}
		raw,err:=base64.StdEncoding.Strict().DecodeString(fields[3]);if err!=nil||base64.StdEncoding.EncodeToString(raw)!=fields[3]||!utf8.Valid(raw){return nil,errors.New("invalid-request")}
		if len(raw)>maxFile{return nil,errors.New("size-limit")};total+=len(raw);if total>maxTotal{return nil,errors.New("size-limit")}
		hash:=sha256.Sum256(raw);if hex.EncodeToString(hash[:])!=fields[2]{return nil,errors.New("invalid-request")}
		files=append(files,inputFile{i,fields[2],raw})
	}
	end,err:=readLine(reader,16);if err!=nil||end!="END"{return nil,errors.New("invalid-request")}
	if _,err:=reader.ReadByte();err!=io.EOF{return nil,errors.New("invalid-request")}
	return files,nil
}
func point(raw []byte, p token.Position) (position,bool) {
	off:=p.Offset
	if off<0||off>len(raw)||p.Line<1||!utf8.Valid(raw[:off]){return position{},false}
	start:=bytes.LastIndexByte(raw[:off],'\n')+1
	col:=1
	for _,r:=range string(raw[start:off]){if r>0xffff{col+=2}else{col++}}
	return position{p.Line,col,off},true
}
func result(in inputFile) fileResult {
	out:=fileResult{Ordinal:in.Ordinal,SHA:in.SHA,Status:"parsed",Reasons:[]string{},Observations:[]observation{}}
	fset:=token.NewFileSet()
	// Only the in-memory bytes. Never parse a directory, load a package, or check types.
	tree,err:=parser.ParseFile(fset,fmt.Sprintf("Unit-%d.go",in.Ordinal),in.Raw,parser.ParseComments|parser.AllErrors|parser.SkipObjectResolution)
	if err!=nil||tree==nil {out.Status="parse-error";out.Reasons=[]string{"parse-error"};return out}
	reasons:=map[string]bool{};aliases:=map[string]string{};shadowed:=map[string]bool{};bound:=0;budget:=false
	for _,im:=range tree.Imports{
		p,err:=strconv.Unquote(im.Path.Value);if err!=nil||!known[p]{continue}
		name:=path.Base(p);if im.Name!=nil{name=im.Name.Name}
		if name=="."{reasons["dot-import-unsupported"]=true;continue};if name=="_"{continue}
		if prev,ok:=aliases[name];ok&&prev!=p{shadowed[name]=true;reasons["ambiguous-import"]=true}
		aliases[name]=p
	}
	// Bounded conservative shadow detection across the entire file: a
	// competing declaration blocks that alias, even outside its true scope.
	// This intentionally loses recall; no type checking or invented binding.
	names:=map[string]bool{};localFuncs:=map[string]bool{}
	add:=func(x *ast.Ident){if x!=nil {names[x.Name]=true;if _,ok:=aliases[x.Name];ok{shadowed[x.Name]=true;reasons["binding-shadowed"]=true}}}
	ast.Inspect(tree,func(n ast.Node)bool{
		if n==nil{return true};bound++;if bound>maxNodes{budget=true;return false}
		switch x:=n.(type){
		case *ast.FuncDecl: add(x.Name);if x.Name!=nil{localFuncs[x.Name.Name]=true}
		case *ast.Field:for _,id:=range x.Names{add(id)}
		case *ast.ValueSpec:for _,id:=range x.Names{add(id)}
		case *ast.TypeSpec:add(x.Name)
		case *ast.AssignStmt:for _,expr:=range x.Lhs{if id,ok:=expr.(*ast.Ident);ok{add(id)}}
		case *ast.RangeStmt:if id,ok:=x.Key.(*ast.Ident);ok{add(id)};if id,ok:=x.Value.(*ast.Ident);ok{add(id)}
		}
		return true
	})
	if budget{out.Status="partial";out.Reasons=[]string{"analysis-limit"};return out}
	for _,group:=range tree.Comments{for _,comment:=range group.List{if strings.HasPrefix(comment.Text,"//go:build")||strings.HasPrefix(comment.Text,"// +build"){reasons["build-context-unknown"]=true}}}
	selector:=func(expr ast.Expr)(string,bool){
		s,ok:=expr.(*ast.SelectorExpr);if !ok{return "",false}
		x,ok:=s.X.(*ast.Ident);if !ok||shadowed[x.Name]{return "",false}
		p,ok:=aliases[x.Name];if !ok{return "",false}
		return p+"."+s.Sel.Name,true
	}
	emit:=func(node ast.Node,family,api,role string,cfg map[string]string){
		if len(out.Observations)>=maxRows{budget=true;return}
		start,a:=point(in.Raw,fset.PositionFor(node.Pos(),false));end,b:=point(in.Raw,fset.PositionFor(node.End(),false))
		if !a||!b||start.ByteOffset>=end.ByteOffset{reasons["invalid-span"]=true;return}
		out.Observations=append(out.Observations,observation{start,end,family,api,role,"definite","source-only","application-or-unknown",cfg})
	}
	bound=0
	ast.Inspect(tree,func(n ast.Node)bool{
		if n==nil{return true};bound++;if bound>maxNodes||budget{budget=true;return false}
		switch x:=n.(type){
		case *ast.CallExpr:
			if name,ok:=selector(x.Fun);ok{
                if r,ok:=calls[name];ok{
                    cfg:=map[string]string{}
                    if name=="crypto/hmac.New" && len(x.Args)==2 {
                        if factory,ok:=selector(x.Args[0]);ok && factory=="crypto/sha256.New" {
                            cfg["digest"]="SHA-256"
                        }
                    }
                    emit(x,r.family,name,r.role,cfg)
                }
            }
			if id,ok:=x.Fun.(*ast.Ident);ok&&localFuncs[id.Name]&&len(aliases)>0{reasons["package-wrapper-unmodeled"]=true}
		case *ast.AssignStmt:
			if len(x.Lhs)>1&&len(x.Rhs)==1{if call,ok:=x.Rhs[0].(*ast.CallExpr);ok{if name,ok:=selector(call.Fun);ok{if _,ok:=calls[name];ok{reasons["multi-return-unmodeled"]=true}}}}
		case *ast.IfStmt:
			if len(aliases)>0{reasons["control-flow-unmodeled"]=true}
		case *ast.CompositeLit:
			name,ok:=selector(x.Type);if !ok{return true}
			if name=="crypto/tls.Config"{
				cfg:=map[string]string{};configSeen:=map[string]bool{}
				for _,elt:=range x.Elts{
					kv,ok:=elt.(*ast.KeyValueExpr);if !ok{continue}
					key,ok:=kv.Key.(*ast.Ident);if !ok{continue}
					if configSeen[key.Name]{if _,ok:=cfg[key.Name];ok{cfg[key.Name]="unknown"};reasons["duplicate-config-key"]=true;continue};configSeen[key.Name]=true
					switch key.Name{
					case "MinVersion","MaxVersion":
						v:="unknown";if sel,ok:=selector(kv.Value);ok{
							switch sel{case "crypto/tls.VersionTLS10":v="TLS1.0";case "crypto/tls.VersionTLS11":v="TLS1.1";case "crypto/tls.VersionTLS12":v="TLS1.2";case "crypto/tls.VersionTLS13":v="TLS1.3"}
						};cfg[key.Name]=v
					case "InsecureSkipVerify":
						v:="unknown";if id,ok:=kv.Value.(*ast.Ident);ok&&!names[id.Name]&&(id.Name=="true"||id.Name=="false"){v=id.Name};cfg[key.Name]=v
					case "ServerName":
						v:="unknown";if lit,ok:=kv.Value.(*ast.BasicLit);ok&&lit.Kind==token.STRING{v="specified-unverified"};cfg[key.Name]=v
					}
				}
				emit(x,"TLS",name,"configuration",cfg)
			}else if name=="crypto/x509.Certificate"||name=="crypto/x509.CertPool"{emit(x,"x509",name,"declaration",map[string]string{})}
		}
		return true
	})
	if budget{out.Observations=[]observation{};reasons["analysis-limit"]=true}
	for reason:=range reasons{out.Reasons=append(out.Reasons,reason)}
	sort.Strings(out.Reasons)
	sort.SliceStable(out.Observations,func(i,j int)bool{
		a,b:=out.Observations[i],out.Observations[j]
		if a.Start.ByteOffset!=b.Start.ByteOffset{return a.Start.ByteOffset<b.Start.ByteOffset}
		if a.End.ByteOffset!=b.End.ByteOffset{return a.End.ByteOffset<b.End.ByteOffset}
		return a.API<b.API
	})
	if len(out.Reasons)>0{out.Status="partial"}
	return out
}
func main(){
	in,err:=request(os.Stdin)
	if err!=nil {b,_:=json.Marshal(response{1,err.Error(),[]fileResult{}});fmt.Println(string(b));os.Exit(2)}
	res:=response{Version:1,Status:"parsed",Files:make([]fileResult,0,len(in))}
	for _,f:=range in{row:=result(f);res.Files=append(res.Files,row);if row.Status!="parsed"{res.Status="partial"}}
	b,err:=json.Marshal(res)
	if err!=nil||len(b)>maxOutput{fmt.Println("{\"version\":1,\"status\":\"size-limit\",\"files\":[]}");os.Exit(2)}
	os.Stdout.Write(b);os.Stdout.Write([]byte{'\n'})
}
