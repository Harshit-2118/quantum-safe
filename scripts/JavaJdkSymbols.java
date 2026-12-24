// Opt-in trusted JDK attribution worker. Never generates bytecode or executes target code.
import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.lang.model.element.*;
import javax.tools.*;
import java.io.*;
import java.net.URI;
import java.nio.charset.*;
import java.nio.*;
import java.security.MessageDigest;
import java.util.*;

class JavaJdkSymbols {
    static final int FILE_MAX=256*1024, TOTAL_MAX=2*1024*1024, COUNT=64, ROW_MAX=4096, TEXT_MAX=1024*1024;
    static final Set<String> APIS=Set.of(
        "java.security.MessageDigest", "javax.crypto.Cipher", "java.security.Signature",
        "javax.crypto.Mac","javax.net.ssl.SSLContext","java.security.KeyPairGenerator",
        "java.security.KeyStore","javax.net.ssl.TrustManagerFactory","javax.net.ssl.KeyManagerFactory",
        "javax.crypto.KeyAgreement","javax.crypto.SecretKeyFactory","java.security.SecureRandom",
        "javax.net.ssl.SSLParameters","javax.net.ssl.SSLEngine");
    static final Set<String> MEMBERS=Set.of("getInstance","getDefault","init","initSign","initVerify","initialize",
        "generateKeyPair","generateSecret","doPhase","doFinal","digest","update","sign","verify","load","getKey",
        "getCertificate","getCertificateChain","getEntry","deleteEntry","setEntry","setKeyEntry",
        "nextBytes","setSeed","getSocketFactory","createSSLEngine","getDefaultSSLParameters","getSupportedSSLParameters",
        "getSSLParameters","setSSLParameters","setUseClientMode","setProtocols","setCipherSuites",
        "setEndpointIdentificationAlgorithm","setNeedClientAuth","setWantClientAuth");
    static class Bad extends RuntimeException {}
    static void need(boolean b){if(!b)throw new Bad();}
    static String line(InputStream in,int cap)throws Exception{
        ByteArrayOutputStream b=new ByteArrayOutputStream(); int c;
        while((c=in.read())!=-1&&c!='\n'){need(c<128&&c!='\r'&&b.size()<cap);b.write(c);}
        need(c=='\n');return b.toString(StandardCharsets.US_ASCII);
    }
    static int num(String s,int max){need(s.matches("[1-9][0-9]{0,6}"));int n=Integer.parseInt(s);need(n<=max);return n;}
    static String sha(byte[] raw)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));}
    static class Source extends SimpleJavaFileObject{
        final int id;final String digest,text;
        Source(int i,String hash,String s,String name)throws Exception{
            super(new URI("mem",null,"/unit-"+i+"/"+name+".java",null),Kind.SOURCE);id=i;digest=hash;text=s;
        }
        @Override public CharSequence getCharContent(boolean ignore){return text;}
    }
    static List<Source> inputs()throws Exception{
        InputStream in=new BufferedInputStream(System.in);String[] h=line(in,64).split("\t",-1);
        need(h.length==2&&h[0].equals("QSJDKSYMBOL/1"));int n=num(h[1],COUNT),total=0;
        List<Source> out=new ArrayList<>();
        for(int i=1;i<=n;i++){
            String[] p=line(in,FILE_MAX*2).split("\t",-1);
            need(p.length==4&&p[0].equals("F")&&num(p[1],COUNT)==i&&p[2].matches("[a-f0-9]{64}"));
            byte[] raw=Base64.getDecoder().decode(p[3]);total+=raw.length;
            need(raw.length<=FILE_MAX&&total<=TOTAL_MAX&&sha(raw).equals(p[2])&&Base64.getEncoder().encodeToString(raw).equals(p[3]));
            String text=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(raw)).toString();
            out.add(new Source(i,p[2],text,"Unit"));
        }
        need(line(in,16).equals("END")&&in.read()==-1);return out;
    }
    static class Diagnostics implements DiagnosticListener<JavaFileObject>{
        final Set<URI> errors=new HashSet<>();boolean global=false;int count=0;
        @Override public void report(Diagnostic<? extends JavaFileObject> d){
            if(++count>4096)throw new Bad();
            if(d.getKind()==Diagnostic.Kind.ERROR){if(d.getSource()==null)global=true;else errors.add(d.getSource().toUri());}
        }
    }
    static StandardJavaFileManager manager(JavaCompiler c,Diagnostics d)throws Exception{
        // Empty approved local locations; only standard installed system
        // modules remain visible. Processor/plugin execution is disabled.
        StandardJavaFileManager f=c.getStandardFileManager(d,Locale.ROOT,StandardCharsets.UTF_8);
        for(StandardLocation l:List.of(StandardLocation.CLASS_PATH,StandardLocation.SOURCE_PATH,StandardLocation.MODULE_PATH,StandardLocation.ANNOTATION_PROCESSOR_PATH))
            f.setLocationFromPaths(l,List.of());
        return f;
    }
    static JavacTask task(JavaCompiler c,StandardJavaFileManager f,Diagnostics d,List<Source> sources){
        return (JavacTask)c.getTask(Writer.nullWriter(),f,d,List.of("-proc:none","-implicit:none","--limit-modules","java.base"),null,sources);
    }
    static class Budget extends TreeScanner<Void,Void>{
        int nodes=0,depth=0;
        @Override public Void scan(Tree t,Void p){
            if(t==null)return null;need(++nodes<=200000&&++depth<=128);
            try{return super.scan(t,p);}finally{depth--;}
        }
    }
    record Point(int line,int column){}
    static int[] lineStarts(String s){
        List<Integer> starts=new ArrayList<>();starts.add(0);
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(c=='\r'){if(i+1<s.length()&&s.charAt(i+1)=='\n')i++;starts.add(i+1);}
            else if(c=='\n')starts.add(i+1);
        }
        return starts.stream().mapToInt(Integer::intValue).toArray();
    }
    static Point point(int[] starts,int index){
        need(index>=0);int line=Arrays.binarySearch(starts,index);if(line<0)line=-line-2;
        return new Point(line+1,index-starts[line]+1);
    }
    static void emit(List<Source> input)throws Exception{
        JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();need(compiler!=null);
        // First parse only to choose an in-memory public top-level filename, never
        // the host path. This avoids spurious public-class/virtual-name errors.
        Diagnostics initial=new Diagnostics();Map<URI,Source> orig=new HashMap<>();for(Source s:input)orig.put(s.toUri(),s);
        List<Source> sources=new ArrayList<>();Map<Integer,String> prefailed=new HashMap<>();
        try(StandardJavaFileManager fm=manager(compiler,initial)){
            JavacTask first=task(compiler,fm,initial,input);Budget b=new Budget();
            for(CompilationUnitTree u:first.parse()){
                Source src=orig.get(u.getSourceFile().toUri());need(src!=null);b.scan(u,null);
                if(initial.global||initial.errors.contains(u.getSourceFile().toUri())||u.getModule()!=null){
                    prefailed.put(src.id,u.getModule()!=null?"unsupported-module":"parse-error");continue;
                }
                String name="Unit";int publics=0;
                for(Tree t:u.getTypeDecls())if(t instanceof ClassTree c&&c.getModifiers().getFlags().contains(Modifier.PUBLIC)){
                    name=c.getSimpleName().toString();publics++;
                }
                if(publics>1||name.isEmpty()){prefailed.put(src.id,"type-error");continue;}
                sources.add(new Source(src.id,src.digest,src.text,name));
            }
        }
        Map<Integer,List<String>> facts=new HashMap<>();Map<Integer,String> status=new HashMap<>(prefailed);
        Diagnostics d=new Diagnostics();Map<URI,Source> by=new HashMap<>();for(Source s:sources)by.put(s.toUri(),s);
        if(!sources.isEmpty())try(StandardJavaFileManager fm=manager(compiler,d)){
            JavacTask t=task(compiler,fm,d,sources);List<CompilationUnitTree> units=new ArrayList<>();Budget b=new Budget();
            for(CompilationUnitTree u:t.parse()){b.scan(u,null);units.add(u);}
            Trees trees=Trees.instance(t);SourcePositions pos=trees.getSourcePositions();
            // Attribution and flow only. No call to generate(), no classloader
            // of target code, no processors, no target build hooks.
            for(Element ignored:t.analyze()){}
            int[] totalRows={0};
            for(CompilationUnitTree u:units){
                Source src=by.get(u.getSourceFile().toUri());need(src!=null);
                String state=d.global||d.errors.contains(src.toUri())?"type-error":"attributed";
                status.put(src.id,state);
                List<String> rows=new ArrayList<>();facts.put(src.id,rows);
                // Do not promote any symbol in an erroneous compilation unit.
                // An error in another unit makes cross-unit resolution uncertain;
                // only fully error-free batch has authority credit.
                if(!state.equals("attributed")||d.global||!d.errors.isEmpty()||!prefailed.isEmpty())continue;
                int[] lineStarts=lineStarts(src.text);
                new TreePathScanner<Void,Void>(){
                    @Override public Void visitMethodInvocation(MethodInvocationTree call,Void unused){
                        ExpressionTree select=call.getMethodSelect();String name=select instanceof MemberSelectTree m?m.getIdentifier().toString():select instanceof IdentifierTree i?i.getName().toString():"";
                        if(MEMBERS.contains(name)){
                            Element e=trees.getElement(getCurrentPath());
                            if(e instanceof ExecutableElement exec&&exec.getEnclosingElement() instanceof TypeElement owner){
                                String q=owner.getQualifiedName().toString();
                                ModuleElement module=t.getElements().getModuleOf(owner);
                                if(APIS.contains(q)&&module!=null&&module.getQualifiedName().contentEquals("java.base")){
                                    long end=pos.getEndPosition(u,select),start=end-name.length();
                                    if(start>=0&&end<=src.text.length()&&src.text.substring((int)start,(int)end).equals(name)){
                                        Point a=point(lineStarts,(int)start);need(++totalRows[0]<=ROW_MAX);
                                        rows.add("F\t"+src.id+"\t"+a.line+"\t"+a.column+"\t"+q+"."+name);
                                    }
                                }
                            }
                        }
                        return super.visitMethodInvocation(call,unused);
                    }
                }.scan(u,null);
            }
            if(!d.errors.isEmpty()||d.global||!prefailed.isEmpty())
                status.replaceAll((k,v)->v.equals("attributed")?"batch-incomplete":v);
        }
        StringBuilder out=new StringBuilder();
        for(Source src:input){
            String state=status.getOrDefault(src.id,"type-error");
            out.append("S\t").append(src.id).append('\t').append(src.digest).append('\t').append(state).append('\n');
            for(String r:facts.getOrDefault(src.id,List.of()))out.append(r).append('\n');
        }
        need(out.length()<=TEXT_MAX);System.out.print(out);
    }
    public static void main(String[] args){
        try{need(args.length==0);emit(inputs());}
        catch(Exception|StackOverflowError e){System.exit(2);}
    }
}
