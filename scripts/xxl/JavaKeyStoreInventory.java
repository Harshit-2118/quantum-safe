// Trusted JDK parser worker. Only parse admitted in-memory source. No target
// compilation, class loading, reflection, keystore reads, provider instantiation,
// hardware access or code execution. Closed TSV output carries source positions.
import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.io.*;
import java.nio.*;
import java.nio.charset.*;
import java.net.URI;
import java.security.MessageDigest;
import java.util.*;

class JavaKeyStoreInventory {
    static final int MAX_FILES=64, MAX_FILE=256*1024, MAX_TOTAL=2*1024*1024, MAX_ROWS=4096;
    static final String KS="java.security.KeyStore", SEC="java.security.Security",
        TM="javax.net.ssl.TrustManagerFactory", KM="javax.net.ssl.KeyManagerFactory",
        SIG="java.security.Signature", SYS="java.lang.System", PRIV="java.security.PrivateKey", PUB="java.security.PublicKey", KEY="java.security.Key";
    static final Set<String> OWNERS=Set.of(KS,SEC,TM,KM,SIG,SYS,PRIV,PUB,KEY);
    static final Set<String> MEMBERS=Set.of("getInstance","getProvider","configure","getKey","getEntry","getCertificate","getCertificateChain","getPublicKey","load","setEntry","setKeyEntry","deleteEntry","init","initSign","initVerify","setProperty","addProvider");
    static class Bad extends RuntimeException {}
    static String line(InputStream s,int n)throws IOException{
        ByteArrayOutputStream b=new ByteArrayOutputStream();int c;
        while((c=s.read())!=-1&&c!='\n'){if(c>127||c=='\r'||b.size()>=n)throw new Bad();b.write(c);}
        if(c==-1)throw new Bad();return b.toString(StandardCharsets.US_ASCII);
    }
    static int integer(String s,int cap){if(!s.matches("[1-9][0-9]{0,8}"))throw new Bad();int i=Integer.parseInt(s);if(i>cap)throw new Bad();return i;}
    static String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    static class Input extends SimpleJavaFileObject{
        final int ord;final String hash,source;
        Input(int ord,String hash,String source){super(URI.create("mem:///Unit-"+ord+".java"),Kind.SOURCE);this.ord=ord;this.hash=hash;this.source=source;}
        @Override public CharSequence getCharContent(boolean x){return source;}
    }
    static List<Input> input()throws Exception{
        InputStream s=new BufferedInputStream(System.in);String[] h=line(s,64).split("\t",-1);
        if(h.length!=2||!h[0].equals("QSKS/1"))throw new Bad();int n=integer(h[1],MAX_FILES),total=0;
        List<Input> out=new ArrayList<>();
        for(int i=1;i<=n;i++){
            String[] t=line(s,MAX_FILE*2).split("\t",-1);
            if(t.length!=4||!t[0].equals("F")||integer(t[1],128)>128||!t[2].matches("[a-f0-9]{64}"))throw new Bad();
            int ord=integer(t[1],128);if(out.stream().anyMatch(f->f.ord==ord))throw new Bad();
            byte[] raw=Base64.getDecoder().decode(t[3]);total+=raw.length;
            if(raw.length>MAX_FILE||total>MAX_TOTAL||!Base64.getEncoder().encodeToString(raw).equals(t[3])||!sha(raw).equals(t[2]))throw new Bad();
            String src=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(raw)).toString();
            out.add(new Input(ord,t[2],src));
        }
        if(!line(s,16).equals("END")||s.read()!=-1)throw new Bad();return out;
    }
    record Pos(int line,int column){}
    record Val(String kind,String name,Object literal,Pos position,String role,String origin) {
        static Val unknown(){return new Val("unknown","",null,null,"unknown","unknown");}
        static Val lit(Object x){return new Val("literal","",x,null,"unknown","unknown");}
        static Val obj(String k,String n){return new Val(k,n,null,null,"unknown","unknown");}
        static Val handle(String kind,Pos p,String role){return new Val(kind,"",null,p,role,"provider-managed");}
    }
    static String dotted(Tree t){
        if(t instanceof IdentifierTree i)return i.getName().toString();
        if(t instanceof MemberSelectTree m){String p=dotted(m.getExpression());return p==null?null:p+"."+m.getIdentifier();}
        return null;
    }
    static class Flow {
        final Input in;final CompilationUnitTree unit;final SourcePositions positions;
        final Set<String> declared,allExact;final Map<String,Set<String>> imports=new HashMap<>(),statics=new HashMap<>();
        final Set<String> wildcard=new HashSet<>(),staticWildcard=new HashSet<>();
        final List<String> rows=new ArrayList<>();final int[] starts;
        final Deque<Set<String>> localTypes=new ArrayDeque<>();Set<String> methods=Set.of();
        int visited=0,depth=0;String reason=null;boolean conditional=false;
        Flow(Input in,CompilationUnitTree unit,SourcePositions positions,Set<String> declared,Set<String> allExact){
            this.in=in;this.unit=unit;this.positions=positions;this.declared=declared;this.allExact=allExact;
            for(ImportTree im:unit.getImports()){
                String q=dotted(im.getQualifiedIdentifier());if(q==null)continue;
                if(q.endsWith(".*")){(im.isStatic()?staticWildcard:wildcard).add(q.substring(0,q.length()-2));continue;}
                int cut=q.lastIndexOf('.');if(cut<1)continue;
                (im.isStatic()?statics:imports).computeIfAbsent(q.substring(cut+1),x->new HashSet<>()).add(im.isStatic()?q.substring(0,cut):q);
            }
            List<Integer> at=new ArrayList<>();at.add(0);String src=in.source;
            for(int i=0;i<src.length();i++)if(src.charAt(i)=='\r'){if(i+1<src.length()&&src.charAt(i+1)=='\n')i++;at.add(i+1);}else if(src.charAt(i)=='\n')at.add(i+1);
            starts=at.stream().mapToInt(Integer::intValue).toArray();
        }
        void tick(){if(++visited>100000||++depth>96)throw new Bad();}
        void done(){depth--;}
        void partial(String r){if(reason==null)reason=r;}
        Pos pos(Tree t){long n=positions.getStartPosition(unit,t);if(n<0||n>in.source.length())throw new Bad();int i=Arrays.binarySearch(starts,(int)n);if(i<0)i=-i-2;return new Pos(i+1,(int)n-starts[i]+1);}
        boolean shadow(String name){return declared.contains(name)||localTypes.stream().anyMatch(x->x.contains(name));}
        String owner(Tree t,Map<String,Val> env){
            String s=dotted(t);if(s==null)return null;String first=s.split("\\.",2)[0];
            if(shadow(first)||env.containsKey(first))return null;
            if(s.contains("."))return OWNERS.contains(s)&&!allExact.contains(s)?s:null;
            Set<String> matches=imports.getOrDefault(s,Set.of());
            if(matches.size()==1){String q=matches.iterator().next();return OWNERS.contains(q)&&!allExact.contains(q)?q:null;}
            if(matches.isEmpty()&&s.equals("System")&&wildcard.isEmpty()&&!allExact.contains(SYS))return SYS;
            if(matches.isEmpty()&&wildcard.size()==1){String q=wildcard.iterator().next()+"."+s;return OWNERS.contains(q)&&!allExact.contains(q)?q:null;}
            return null;
        }
        void fact(Tree t,String op,String evidence,String why,Val key,Val cert,boolean cfg){
            if(rows.size()>=MAX_ROWS)throw new Bad();Pos p=pos(t);
            String ev=evidence.equals("bound-call")&&conditional?"conditional-call":evidence;
            Pos k=key==null?null:key.position,c=cert==null?null:cert.position;
            rows.add(String.join("\t","F",Integer.toString(in.ord),Integer.toString(p.line),Integer.toString(p.column),
                op,ev,why==null?"-":why,k==null?"0":Integer.toString(k.line),k==null?"0":Integer.toString(k.column),
                k==null?"-":key.role,k==null?"-":key.origin,c==null?"0":Integer.toString(c.line),c==null?"0":Integer.toString(c.column),cfg?"1":"0"));
        }
        void unknown(Tree t,String op){fact(t,op,"unknown","unsupported-form",null,null,false);partial("unsupported-form");}
        boolean relevant(Tree t){if(t==null)return false;return Boolean.TRUE.equals(new TreeScanner<Boolean,Void>(){
            @Override public Boolean reduce(Boolean a,Boolean b){return Boolean.TRUE.equals(a)||Boolean.TRUE.equals(b);}
            @Override public Boolean visitMethodInvocation(MethodInvocationTree n,Void v){
                String q=dotted(n.getMethodSelect());
                if(q!=null&&MEMBERS.contains(q.substring(q.lastIndexOf('.')+1)))return true;
                return super.visitMethodInvocation(n,v);
            }
        }.scan(t,null));}
        void analyze(){
            for(Tree item:unit.getTypeDecls())if(item instanceof ClassTree c)clazz(c);
        }
        void clazz(ClassTree c){
            Set<String> names=new HashSet<>();names.add(c.getSimpleName().toString());
            for(TypeParameterTree p:c.getTypeParameters())names.add(p.getName().toString());
            Map<String,Val> fields=new HashMap<>();Set<String> ms=new HashSet<>();
            for(Tree m:c.getMembers()){
                if(m instanceof ClassTree n)names.add(n.getSimpleName().toString());
                if(m instanceof VariableTree v)fields.put(v.getName().toString(), Val.unknown());
                if(m instanceof MethodTree f)ms.add(f.getName().toString());
            }
            localTypes.push(names);Set<String> old=methods;methods=ms;
            try{
                // Source declaration fields are scanned, but no inter-method
                // mutable receiver propagation is claimed.
                for(Tree m:c.getMembers())if(m instanceof VariableTree v&&v.getInitializer()!=null)eval(v.getInitializer(),new HashMap<>(fields));
                else if(m instanceof BlockTree b)block(b.getStatements(),new HashMap<>(fields));
                for(Tree m:c.getMembers())if(m instanceof MethodTree f&&f.getBody()!=null){
                    Set<String> scope=new HashSet<>();for(TypeParameterTree p:f.getTypeParameters())scope.add(p.getName().toString());
                    localTypes.push(scope);
                    try{
                        Map<String,Val> env=new HashMap<>(fields);for(VariableTree p:f.getParameters())env.put(p.getName().toString(),Val.unknown());
                        block(f.getBody().getStatements(),env);
                    }finally{localTypes.pop();}
                }else if(m instanceof ClassTree n)clazz(n);
            }finally{methods=old;localTypes.pop();}
        }
        boolean block(List<? extends StatementTree> ss,Map<String,Val> env){for(StatementTree s:ss)if(stmt(s,env))return true;return false;}
        boolean stmt(StatementTree s,Map<String,Val> env){
            if(s==null)return false;tick();
            try{
                if(s instanceof VariableTree v){String n=v.getName().toString();env.put(n,Val.unknown());env.put(n,eval(v.getInitializer(),env));}
                else if(s instanceof ExpressionStatementTree e)eval(e.getExpression(),env);
                else if(s instanceof ReturnTree r){eval(r.getExpression(),env);return true;}
                else if(s instanceof ThrowTree t){eval(t.getExpression(),env);return true;}
                else if(s instanceof BlockTree b){
                    Map<String,Val> sub=new HashMap<>(env);Set<String> newNames=new HashSet<>();for(Tree t:b.getStatements())if(t instanceof VariableTree v)newNames.add(v.getName().toString());else if(t instanceof ClassTree c)newNames.add(c.getSimpleName().toString());
                    boolean stop=block(b.getStatements(),sub);for(String n:new ArrayList<>(env.keySet()))if(!newNames.contains(n))env.put(n,sub.getOrDefault(n,Val.unknown()));return stop;
                }else if(s instanceof IfTree i){
                    Val cond=eval(i.getCondition(),env);
                    if(cond.literal instanceof Boolean b)return stmt(b?i.getThenStatement():i.getElseStatement(),env);
                    Map<String,Val> l=new HashMap<>(env),r=new HashMap<>(env);boolean old=conditional;conditional=true;
                    boolean ls,rs;try{ls=stmt(i.getThenStatement(),l);rs=stmt(i.getElseStatement(),r);}finally{conditional=old;}
                    if(ls&&rs)return true;
                    if(ls||rs){Map<String,Val> survivor=ls?r:l;for(String n:env.keySet())env.put(n,survivor.getOrDefault(n,Val.unknown()));return false;}
                    for(String n:env.keySet())env.put(n,Objects.equals(l.get(n),r.get(n))?l.get(n):Val.unknown());
                }else if(s instanceof ClassTree c){env.put(c.getSimpleName().toString(),Val.unknown());if(relevant(c))partial("unsupported-form");}
                else if(!(s instanceof EmptyStatementTree)){if(relevant(s))partial("unsupported-form");env.replaceAll((k,v)->Val.unknown());}
                return false;
            } finally{done();}
        }
        void opaqueMutation(Tree e,Map<String,Val> env){
            boolean[] calls={false},reference={false},writes={false},wide={false};Set<String> changed=new HashSet<>();
            new TreeScanner<Void,Void>(){
                void mark(Tree t){writes[0]=true;if(t instanceof IdentifierTree id)changed.add(id.getName().toString());else wide[0]=true;}
                @Override public Void visitAssignment(AssignmentTree t,Void v){mark(t.getVariable());return super.visitAssignment(t,v);}
                @Override public Void visitCompoundAssignment(CompoundAssignmentTree t,Void v){mark(t.getVariable());return super.visitCompoundAssignment(t,v);}
                @Override public Void visitUnary(UnaryTree t,Void v){if(Set.of(Tree.Kind.PREFIX_INCREMENT,Tree.Kind.PREFIX_DECREMENT,Tree.Kind.POSTFIX_INCREMENT,Tree.Kind.POSTFIX_DECREMENT).contains(t.getKind()))mark(t.getExpression());return super.visitUnary(t,v);}
                @Override public Void visitMethodInvocation(MethodInvocationTree t,Void v){calls[0]=true;return super.visitMethodInvocation(t,v);}
                @Override public Void visitNewClass(NewClassTree t,Void v){calls[0]=true;return super.visitNewClass(t,v);}
                @Override public Void visitIdentifier(IdentifierTree t,Void v){Val x=env.get(t.getName().toString());if(x!=null&&!x.kind.equals("unknown")&&!x.kind.equals("literal"))reference[0]=true;return null;}
            }.scan(e,null);
            for(String k:changed)if(env.containsKey(k))env.put(k,Val.unknown());
            if(wide[0]||calls[0]&&reference[0])env.replaceAll((k,v)->Val.unknown());
            if(writes[0]||calls[0]&&reference[0])partial("ambiguous-binding");
        }
        Val eval(ExpressionTree e,Map<String,Val> env){
            if(e==null)return Val.unknown();tick();
            try{
                if(e instanceof LiteralTree l)return Val.lit(l.getValue());
                if(e instanceof IdentifierTree i)return env.getOrDefault(i.getName().toString(),Val.unknown());
                if(e instanceof ParenthesizedTree p)return eval(p.getExpression(),env);
                if(e instanceof AssignmentTree a){
                    Val value=eval(a.getExpression(),env);if(a.getVariable() instanceof IdentifierTree i){env.put(i.getName().toString(),value);return value;}
                    env.replaceAll((k,v)->Val.unknown());partial("ambiguous-binding");return Val.unknown();
                }
                if(e instanceof TypeCastTree c){
                    // Cast can narrow static type but never establish actual key
                    // material type; keep opaque handle site only.
                    Val v=eval(c.getExpression(),env);
                    String cast=owner(c.getType(),env);
                    return v.kind.equals("key")&&cast!=null&&Set.of(PRIV,PUB,KEY).contains(cast)?v:Val.unknown();
                }
                if(e instanceof MethodInvocationTree n)return call(n,env);
                opaqueMutation(e,env);
                if(relevant(e))partial("unsupported-form");
                return Val.unknown();
            }finally{done();}
        }
        Val call(MethodInvocationTree call,Map<String,Val> env){
            String method,who=null;Val recv=Val.unknown();ExpressionTree select=call.getMethodSelect();
            if(select instanceof MemberSelectTree s){
                method=s.getIdentifier().toString();who=owner(s.getExpression(),env);
                if(who==null)recv=eval(s.getExpression(),env);
            }else if(select instanceof IdentifierTree id){
                method=id.getName().toString();Set<String> choices=statics.getOrDefault(method,Set.of());
                if(!methods.contains(method)&&!env.containsKey(method)&&choices.size()==1&&staticWildcard.isEmpty()){
                    String q=choices.iterator().next();if(OWNERS.contains(q)&&!allExact.contains(q))who=q;
                }
                if(who==null&&method.equals("getInstance")&&(choices.stream().anyMatch(OWNERS::contains)||staticWildcard.stream().anyMatch(OWNERS::contains)))partial("ambiguous-binding");
            }else return Val.unknown();
            List<Val> args=new ArrayList<>();for(ExpressionTree a:call.getArguments())args.add(eval(a,env));
            int n=args.size();Object first=n==0?null:args.get(0).literal;
            if(KS.equals(who)&&method.equals("getInstance")){
                if(n<1||n>2||args.get(0).kind.equals("literal")&&!(first instanceof String)||n==2&&args.get(1).kind.equals("literal")&&!(args.get(1).literal instanceof String)){unknown(call,"keystore-setup");return Val.unknown();}
                String format=first instanceof String s?s:null;
                String op=format==null?"keystore-format-unknown":switch(format){
                    case "PKCS12"->"keystore-pkcs12";case "JKS"->"keystore-jks";case "PKCS11"->"keystore-pkcs11";case "AndroidKeyStore"->"keystore-android";
                    case "Windows-MY","Windows-ROOT","KeychainStore"->"keystore-setup";default->"keystore-format-unknown";
                };
                if(op.equals("keystore-format-unknown")){fact(call,op,"unknown","unknown",null,null,true);partial("unsupported-form");}
                else fact(call,op,n==2&&!args.get(1).kind.equals("literal")&&!args.get(1).kind.equals("pkcs11")?"conditional-call":"bound-call","runtime-unverified",null,null,true);
                return Val.obj("store",op);
            }
            if(SEC.equals(who)&&method.equals("getProvider")&&n==1&&"SunPKCS11".equals(first)){
                fact(call,"keystore-pkcs11","configured","runtime-unverified",null,null,true);return Val.obj("pkcs11","unselected");
            }
            if(recv.kind.equals("pkcs11")&&method.equals("configure")){
                if(n!=1){unknown(call,"configuration");return Val.unknown();}
                fact(call,"configuration","configured","runtime-unverified",null,null,true);return Val.obj("pkcs11","configured");
            }
            if(SEC.equals(who)&&method.equals("addProvider")&&n==1&&args.get(0).kind.equals("pkcs11")){
                fact(call,"configuration","configured","runtime-unverified",null,null,true);return Val.unknown();
            }
            if(SYS.equals(who)&&method.equals("setProperty")&&n==2&&("javax.net.ssl.trustStore".equals(first)||"javax.net.ssl.keyStore".equals(first))){
                fact(call,"javax.net.ssl.trustStore".equals(first)?"truststore-reference":"keystore-setup","configured","runtime-unverified",null,null,true);return Val.unknown();
            }
            if((TM.equals(who)||KM.equals(who)||SIG.equals(who))&&method.equals("getInstance")){
                // All supported factory overloads have a String algorithm
                // and an optional String or Provider. A wrong scalar literal
                // must not manufacture receiver ownership for a later init.
                if(n<1||n>2||args.get(0).kind.equals("literal")&&!(first instanceof String)||
                    n==2&&args.get(1).kind.equals("literal")&&!(args.get(1).literal instanceof String)){
                    partial("unsupported-form");return Val.unknown();
                }
                return Val.obj(TM.equals(who)?"trust-manager":KM.equals(who)?"key-manager":"signature","");
            }
            if(recv.kind.equals("trust-manager")&&method.equals("init")){
                if(n==1&&args.get(0).kind.equals("store"))
                    fact(call,"truststore-reference","configured","runtime-unverified",null,null,true);
                else unknown(call,"truststore-reference");
                return Val.unknown();
            }
            if(recv.kind.equals("key-manager")&&method.equals("init")){
                if(n==2&&args.get(0).kind.equals("store"))
                    fact(call,"keystore-setup","configured","runtime-unverified",null,null,true);
                else unknown(call,"keystore-setup");
                return Val.unknown();
            }
            if(recv.kind.equals("store")){
                if(Set.of("load","getKey","getEntry","getCertificate","getCertificateChain","setEntry","setKeyEntry","deleteEntry").contains(method)){
                    boolean arity=switch(method){case "load"->n==1||n==2;case "getKey","getEntry"->n==2;case "setEntry"->n==3;case "getCertificate","getCertificateChain","deleteEntry"->n==1;case "setKeyEntry"->n==3||n==4;default->false;};
                    String op=switch(method){case "getKey"->"key-handle";case "getCertificate","getCertificateChain"->"certificate-load";case "setEntry","setKeyEntry"->"key-write";case "deleteEntry"->"delete-request";default->"key-read";};
                    if(!arity||!method.equals("load")&&args.get(0).kind.equals("literal")&&!(first instanceof String)){unknown(call,op);return Val.unknown();}
                    if(method.equals("getEntry")){fact(call,op,"bound-call","runtime-unverified",null,null,false);return Val.unknown();}
                    if(method.equals("getKey")){
                        Val key=Val.handle("key",pos(call),"unknown");fact(call,op,"bound-call","runtime-unverified",key,null,false);return key;
                    }
                    if(method.equals("getCertificate")){
                        Val cert=Val.handle("certificate",pos(call),"unknown");fact(call,op,"bound-call","runtime-unverified",null,cert,false);return cert;
                    }
                    if(method.equals("getCertificateChain")){
                        fact(call,op,"bound-call","runtime-unverified",null,null,false);return Val.unknown();
                    }
                    Val key=n>=2&&args.get(1).kind.equals("key")?args.get(1):null;
                    fact(call,op,"bound-call","runtime-unverified",key,null,false);return Val.unknown();
                }
            }
            if(recv.kind.equals("certificate")&&method.equals("getPublicKey")){
                if(n!=0){unknown(call,"public-key");return Val.unknown();}
                Val key=Val.handle("key",pos(call),"public");fact(call,"public-key","bound-call","runtime-unverified",key,recv,false);return key;
            }
            if(recv.kind.equals("signature")&&(method.equals("initSign")&&n>=1&&n<=2||method.equals("initVerify")&&n==1)){
                if(args.get(0).kind.equals("key")&&!(method.equals("initSign")&&args.get(0).role.equals("public"))){
                    fact(call,"initialize","bound-call","runtime-unverified",args.get(0),null,false);return Val.unknown();
                }
            }
            if(!recv.kind.equals("unknown")||args.stream().anyMatch(v->Set.of("store","key","certificate","signature","pkcs11").contains(v.kind))){
                env.replaceAll((k,v)->Val.unknown());partial("ambiguous-binding");
            }
            return Val.unknown();
        }
    }
    static void mainResult(List<Input> ins)throws Exception{
        JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();if(compiler==null){for(Input i:ins)System.out.println("S\t"+i.ord+"\t"+"unavailable\tmissing-parser");return;}
        DiagnosticCollector<JavaFileObject> diagnostics=new DiagnosticCollector<>();
        try(StandardJavaFileManager fm=compiler.getStandardFileManager(diagnostics,Locale.ROOT,StandardCharsets.UTF_8)){
            JavacTask task=(JavacTask)compiler.getTask(Writer.nullWriter(),fm,diagnostics,List.of("-proc:none","-implicit:none","--class-path",".","--source-path","."),null,ins);
            List<CompilationUnitTree> units=new ArrayList<>();for(CompilationUnitTree u:task.parse())units.add(u);
            SourcePositions positions=Trees.instance(task).getSourcePositions();
            Set<URI> errors=new HashSet<>();boolean global=false;
            for(Diagnostic<? extends JavaFileObject> d:diagnostics.getDiagnostics())if(d.getKind()==Diagnostic.Kind.ERROR){if(d.getSource()==null)global=true;else errors.add(d.getSource().toUri());}
            Map<URI,CompilationUnitTree> by=new HashMap<>();
            Map<String,Set<String>> pkgs=new HashMap<>();Set<String> exact=new HashSet<>();
            for(CompilationUnitTree u:units){
                URI uri=u.getSourceFile().toUri();by.put(uri,u);if(errors.contains(uri)||global)continue;
                String pkg=u.getPackageName()==null?"":u.getPackageName().toString();
                for(Tree t:u.getTypeDecls())if(t instanceof ClassTree c){String name=c.getSimpleName().toString();pkgs.computeIfAbsent(pkg,k->new HashSet<>()).add(name);}
                new TreeScanner<Void,Void>(){
                    Deque<String> nesting=new ArrayDeque<>();
                    @Override public Void visitClass(ClassTree c,Void v){String name=c.getSimpleName().toString();if(name.isEmpty())return super.visitClass(c,v);nesting.addLast(name);exact.add((pkg.isEmpty()?"":pkg+".")+String.join(".",nesting));try{return super.visitClass(c,v);}finally{nesting.removeLast();}}
                }.scan(u,null);
            }
            int rows=0;
            for(Input i:ins){
                CompilationUnitTree u=by.get(i.toUri());
                if(u==null||global||errors.contains(i.toUri())){System.out.println("S\t"+i.ord+"\tpartial\tpartial-source");continue;}
                try{
                    String pkg=u.getPackageName()==null?"":u.getPackageName().toString();
                    Flow f=new Flow(i,u,positions,pkgs.getOrDefault(pkg,Set.of()),exact);f.analyze();
                    if(rows+f.rows.size()>MAX_ROWS)throw new Bad();rows+=f.rows.size();
                    System.out.println("S\t"+i.ord+"\t"+(f.reason==null?"parsed\t-":"partial\t"+f.reason));
                    for(String r:f.rows)System.out.println(r);
                }catch(Bad|StackOverflowError ignored){System.out.println("S\t"+i.ord+"\tpartial\tlimit");}
            }
        }
    }
    public static void main(String[] args){try{if(args.length!=0)throw new Bad();mainResult(input());}catch(Exception|StackOverflowError e){System.exit(1);}}
}
