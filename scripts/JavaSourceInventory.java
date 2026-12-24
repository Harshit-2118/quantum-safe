// Trusted source-only parser worker. Target input is never compiled, loaded or executed.
import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.io.*;
import java.nio.*;
import java.nio.charset.*;
import java.net.URI;
import java.security.MessageDigest;
import java.util.*;

class JavaSourceInventory {
    static final int FILE_MAX=256*1024, TOTAL_MAX=2*1024*1024, FILE_COUNT=64, ROW_MAX=2048, OUTPUT_MAX=2*1024*1024;
    static final String C="javax.crypto.Cipher", SG="java.security.Signature", KP="java.security.KeyPairGenerator",
      KA="javax.crypto.KeyAgreement", MD="java.security.MessageDigest", MAC="javax.crypto.Mac", SKF="javax.crypto.SecretKeyFactory",
      RAND="java.security.SecureRandom", TLS="javax.net.ssl.SSLContext", PARAM="javax.net.ssl.SSLParameters", ENGINE="javax.net.ssl.SSLEngine", SOCKET_FACTORY="javax.net.ssl.SSLSocketFactory",
      B="org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder", P="org.springframework.security.crypto.factory.PasswordEncoderFactories",
      JWT="org.springframework.security.oauth2.jwt.NimbusJwtDecoder", PE="org.springframework.security.crypto.password.PasswordEncoder";
    static final String ABEAN="org.springframework.context.annotation.Bean", ACONF="org.springframework.context.annotation.Configuration",
      APRIMARY="org.springframework.context.annotation.Primary", APROFILE="org.springframework.context.annotation.Profile",
      AQUAL="org.springframework.beans.factory.annotation.Qualifier", AVALUE="org.springframework.beans.factory.annotation.Value",
      APROP="org.springframework.boot.context.properties.ConfigurationProperties", ATEST="org.springframework.boot.test.context.TestConfiguration",
      ACOND="org.springframework.boot.autoconfigure.condition.ConditionalOnProperty", ASCOPE="org.springframework.context.annotation.Scope", JUN="org.junit.jupiter.api.Test", JUN4="org.junit.Test";
    static final Set<String> API=Set.of(C,SG,KP,KA,MD,MAC,SKF,RAND,TLS,PARAM,ENGINE,B,P,JWT,PE);
    static final Set<String> ANN=Set.of(ABEAN,ACONF,APRIMARY,APROFILE,AQUAL,AVALUE,APROP,ATEST,ACOND,ASCOPE,JUN,JUN4);
    static Map<String,Object> m(Object... a) {
        Map<String,Object> out=new LinkedHashMap<>();
        for(int i=0;i<a.length;i+=2)out.put((String)a[i],a[i+1]); return out;
    }
    static String json(Object o) {
        StringBuilder b=new StringBuilder(); json(b,o); return b.toString();
    }
    static void json(StringBuilder b,Object o) {
        if(o==null)b.append("null");
        else if(o instanceof Boolean || o instanceof Number)b.append(o);
        else if(o instanceof String s) {
            b.append('"'); for(int i=0;i<s.length();i++) {
                char c=s.charAt(i);
                switch(c){case '"':b.append("\\\"");break;case '\\':b.append("\\\\");break;
                    case '\n':b.append("\\n");break;case '\r':b.append("\\r");break;case '\t':b.append("\\t");break;
                    default: if(c<32)b.append(String.format("\\u%04x",(int)c));else b.append(c);}
            }b.append('"');
        } else if(o instanceof Map<?,?> map) {b.append('{');boolean sep=false;for(var e:map.entrySet()){if(sep)b.append(',');sep=true;json(b,e.getKey());b.append(':');json(b,e.getValue());}b.append('}');}
        else if(o instanceof Iterable<?> it){b.append('[');boolean sep=false;for(Object x:it){if(sep)b.append(',');sep=true;json(b,x);}b.append(']');}
        else throw new IllegalArgumentException();
        if(b.length()>OUTPUT_MAX)throw new Fail("size-limit");
    }
    static class Fail extends RuntimeException { final String reason; Fail(String r){reason=r;} }
    static String line(InputStream in,int max) throws IOException {
        ByteArrayOutputStream b=new ByteArrayOutputStream(); int c;
        while((c=in.read())!=-1 && c!='\n'){
            if(c>127||c=='\r'||b.size()>=max)throw new Fail("invalid-request");
            b.write(c);
        }
        if(c==-1)throw new Fail("invalid-request");
        return b.toString(StandardCharsets.US_ASCII);
    }
    static int integer(String s,int max) {
        if(!s.matches("0|[1-9][0-9]{0,8}"))throw new Fail("invalid-request");
        int n=Integer.parseInt(s);if(n>max)throw new Fail("size-limit");return n;
    }
    static String decode(String s,int max) {
        if(s.length()>((max+2)/3)*4)throw new Fail("size-limit");
        try{
            byte[] raw=Base64.getDecoder().decode(s);
            if(raw.length>max)throw new Fail("size-limit");
            if(!Base64.getEncoder().encodeToString(raw).equals(s))throw new Fail("invalid-request");
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(raw)).toString();
        }catch(CharacterCodingException|IllegalArgumentException e){throw new Fail("invalid-request");}
    }
    static String sha(String s) {
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));}
        catch(Exception e){throw new Fail("worker-error");}
    }
    static class InputFile extends SimpleJavaFileObject {
        final int ordinal;final String sha,source;final boolean normalizeBom;
        InputFile(int o,String sha,String s,boolean normalizeBom){super(URI.create("mem:///Unit-"+o+".java"),Kind.SOURCE);ordinal=o;this.sha=sha;source=s;this.normalizeBom=normalizeBom&&s.startsWith("\ufeff");}
        @Override public CharSequence getCharContent(boolean ignore){return normalizeBom?" "+source.substring(1):source;}
    }
    record Request(List<InputFile> files,Set<String> profiles,Map<String,String> properties,boolean profileSupplied,boolean canonicalAnchors){}
    static Request request() throws IOException {
        InputStream in=new BufferedInputStream(System.in);
        String[] h=line(in,128).split("\t",-1);
        if(h.length!=4)throw new Fail("invalid-request");
        boolean canonical=h[0].equals("QSJAVA/2");
        if(!h[0].equals("QSJAVA/1")&&!canonical)throw new Fail("unsupported-protocol");
        int count=integer(h[1],FILE_COUNT), pc=integer(h[2],32), vc=integer(h[3],32),total=0;
        if(count==0)throw new Fail("invalid-request");
        List<InputFile> files=new ArrayList<>();
        for(int i=1;i<=count;i++){
            String[] r=line(in,((FILE_MAX+2)/3)*4+96).split("\t",-1);
            if(r.length!=4||!r[0].equals("F")||integer(r[1],FILE_COUNT)!=i||!r[2].matches("[a-f0-9]{64}"))throw new Fail("invalid-request");
            String src=decode(r[3],FILE_MAX);total+=src.getBytes(StandardCharsets.UTF_8).length;
            if(total>TOTAL_MAX)throw new Fail("size-limit");
            if(!sha(src).equals(r[2]))throw new Fail("invalid-request");
            files.add(new InputFile(i,r[2],src,canonical));
        }
        Set<String> profiles=new TreeSet<>();Map<String,String> props=new TreeMap<>();
        for(int i=0;i<pc;i++){
            String[] r=line(in,512).split("\t",-1);
            if(r.length!=2||!r[0].equals("P")||!profiles.add(decode(r[1],256)))throw new Fail("invalid-request");
        }
        for(int i=0;i<vc;i++){
            String[] r=line(in,768).split("\t",-1);
            if(r.length!=3||!r[0].equals("V")||props.putIfAbsent(decode(r[1],256),decode(r[2],256))!=null)throw new Fail("invalid-request");
        }
        if(!line(in,16).equals("END")||in.read()!=-1)throw new Fail("invalid-request");
        return new Request(files,profiles,props,pc>0,canonical);
    }
    static class Budget extends TreeScanner<Void,Void> {
        int count=0,depth=0;
        @Override public Void scan(Tree node,Void p){
            if(node==null)return null;
            if(++count>50000||++depth>128)throw new Fail("analysis-limit");
            try{return super.scan(node,p);}finally{depth--;}
        }
    }
    record Pos(int line,int column){}
    record Val(String kind,String owner,String family,Object literal,String reason,boolean possible) {
        static Val unknown(String r){return new Val("unknown",null,"unknown",null,r,false);}
        static Val lit(Object o){return new Val("literal",null,null,o,null,false);}
        static Val inst(String o,String f,boolean p){return new Val("instance",o,f,null,null,p);}
        static Val lost(){return new Val("lost",null,"unknown",null,"receiver-unknown",false);}
        static Val injection(String f,String how){return new Val("injected",PE,f,null,how,true);}
        boolean isInstance(){return kind.equals("instance")||kind.equals("injected")||kind.equals("injected-collection");}
    }
    record Bean(String name,String family,boolean primary,String profile,boolean conditional,boolean test){}
    record Context(String type,boolean bean,boolean conditional){Context(String type,boolean bean){this(type,bean,false);}}
    static class FileState {
        final InputFile input; final CompilationUnitTree tree;final SourcePositions positions; final Request request;final Set<String> declared;
        final Map<String,Set<String>> imports=new HashMap<>(), staticImports=new HashMap<>();
        final Set<String> wildcard=new HashSet<>(), staticWildcard=new HashSet<>(), reasons=new TreeSet<>();
        final List<Map<String,Object>> rows=new ArrayList<>();
        final Set<String> exactDeclared;
        final boolean springFile; final boolean beanGraphIncomplete;
        final List<Bean> beanList;
        final int[] lines;
        boolean emitting=true;
        final Deque<Set<String>> typeScopes=new ArrayDeque<>();
        Set<String> activeMutableFields=Set.of();
        Map<String,Val> activeStableFields=Map.of(), activeStaticEnv=Map.of();
        boolean activeStaticContext=false;
        FileState(InputFile i,CompilationUnitTree t,SourcePositions pos,Request r,Set<String> dec,Set<String> fqd,List<Bean> beans,boolean graphIncomplete){
            input=i;tree=t;positions=pos;request=r;declared=dec;exactDeclared=fqd;beanList=beans;beanGraphIncomplete=graphIncomplete;
            for(ImportTree im:t.getImports()){
                String name=dotted(im.getQualifiedIdentifier());
                if(name==null)continue;
                if(name.endsWith(".*")){(im.isStatic()?staticWildcard:wildcard).add(name.substring(0,name.length()-2));}
                else {String member=name.substring(name.lastIndexOf('.')+1);
                    (im.isStatic()?staticImports:imports).computeIfAbsent(member,k->new HashSet<>()).add(im.isStatic()?name.substring(0,name.lastIndexOf('.')):name);}
            }
            springFile=imports.values().stream().anyMatch(xs->xs.stream().anyMatch(x->x.startsWith("org.springframework.")));
            List<Integer> starts=new ArrayList<>();starts.add(0);String s=i.source;
            for(int p=0;p<s.length();p++){
                if(s.charAt(p)=='\r'){if(p+1<s.length()&&s.charAt(p+1)=='\n')p++;starts.add(p+1);}
                else if(s.charAt(p)=='\n')starts.add(p+1);
            }
            lines=starts.stream().mapToInt(Integer::intValue).toArray();
            if(i.normalizeBom)reasons.add("leading-bom-normalized");
        }
        Pos pos(long i){
            if(i<0||i>input.source.length())throw new Fail("invalid-span");
            int off=(int)i, idx=Arrays.binarySearch(lines,off);if(idx<0)idx=-idx-2;
            return new Pos(idx+1,off-lines[idx]+1);
        }
        void row(Tree node,String family,String api,String role,String certain,Context ctx,Map<String,Object> config) {
            if(!emitting)return;
            if(rows.size()>=ROW_MAX)throw new Fail("analysis-limit");
            long s=positions.getStartPosition(tree,node),e=positions.getEndPosition(tree,node);if(e<s||s<0)throw new Fail("invalid-span");
            Pos start=pos(s),end=pos(e);
            Map<String,Object> row=m("start",m("line",start.line,"column",start.column),"end",m("line",end.line,"column",end.column),
                "family",family,"api",api,"role",role,"certainty",certain,"evidence","source-only","context",ctx.type,"configuration",config);
            if(request.canonicalAnchors)row.put("canonicalAnchor",canonicalAnchor(node,s,e));
            rows.add(row);
        }
        // AST member-name anchor, not the start of the receiver expression.
        // Unicode-translated identifiers have no exact spelling at this span;
        // report null instead of fabricating source columns.
        Object canonicalAnchor(Tree node,long start,long end) {
            Tree selector;String name;
            if(node instanceof MethodInvocationTree call){
                selector=call.getMethodSelect();
                if(selector instanceof MemberSelectTree m)name=m.getIdentifier().toString();
                else if(selector instanceof IdentifierTree i)name=i.getName().toString();
                else return null;
            }else if(node instanceof NewClassTree ctor){
                selector=ctor.getIdentifier();
                if(selector instanceof MemberSelectTree m)name=m.getIdentifier().toString();
                else if(selector instanceof IdentifierTree i)name=i.getName().toString();
                else return null;
            }else return null;
            long e=positions.getEndPosition(tree,selector),s=e-name.length();
            if(s<start||e>end||e>input.source.length()||s<0||
               !input.source.substring((int)s,(int)e).equals(name))return null;
            Pos p=pos(s);return m("line",p.line,"column",p.column);
        }
        static String dotted(Tree t){
            if(t instanceof IdentifierTree i)return i.getName().toString();
            if(t instanceof MemberSelectTree m){String left=dotted(m.getExpression());return left==null?null:left+"."+m.getIdentifier();}
            return null;
        }
        String owner(Tree t,Map<String,Val> env,Set<String> allowed){
            String name=dotted(t);if(name==null)return null;
            String first=name.split("\\.",2)[0];
            if(env.containsKey(first)||shadowedType(first))return null;
            if(name.contains("."))return allowed.contains(name)&&!exactDeclared.contains(name)?name:null;
            Set<String> match=imports.getOrDefault(name,Set.of());
            if(match.size()==1){String owner=match.iterator().next();return allowed.contains(owner)&&!exactDeclared.contains(owner)?owner:null;}
            if(!match.isEmpty()||wildcard.size()!=1)return null;
            String q=wildcard.iterator().next()+"."+name;
            return allowed.contains(q)&&!exactDeclared.contains(q)?q:null;
        }
        boolean shadowedType(String first){
            return declared.contains(first)||typeScopes.stream().anyMatch(scope->scope.contains(first));
        }
        Set<String> classScope(ClassTree c){
            Set<String> names=new HashSet<>();names.add(c.getSimpleName().toString());
            for(TypeParameterTree param:c.getTypeParameters())names.add(param.getName().toString());
            for(Tree member:c.getMembers())if(member instanceof ClassTree nested)names.add(nested.getSimpleName().toString());
            return names;
        }
        String annotation(AnnotationTree a){return owner(a.getAnnotationType(),Map.of(),ANN);}
        AnnotationTree ann(ModifiersTree mod,String wanted){for(AnnotationTree a:mod.getAnnotations())if(wanted.equals(annotation(a)))return a;return null;}
        String annString(AnnotationTree a){
            if(a==null||a.getArguments().size()!=1)return null;ExpressionTree x=a.getArguments().get(0);
            if(x instanceof AssignmentTree t)x=t.getExpression();
            if(x instanceof LiteralTree t&&t.getValue() instanceof String s)return s;
            return null;
        }
        boolean annAny(ModifiersTree mod,String... names){for(String n:names)if(ann(mod,n)!=null)return true;return false;}
        // Detect potential relaxed-spelling conflicts in explicit synthetic
        // input. This is a conservative ambiguity guard, not a Spring binder.
        String propertyFold(String key){
            if(key==null||!key.matches("[A-Za-z0-9._-]{1,128}"))return null;
            String fold=key.replaceAll("[._-]","").toLowerCase(Locale.ROOT);
            return fold.isEmpty()?null:fold;
        }
        String exactProperty(String key){
            String value=request.properties.get(key);
            if(value==null)return null;
            String fold=propertyFold(key);
            if(fold!=null)for(var e:request.properties.entrySet()){
                if(!key.equals(e.getKey())&&fold.equals(propertyFold(e.getKey()))&&!Objects.equals(value,e.getValue()))return null;
            }
            return value;
        }
        boolean simpleProfile(String value){return value!=null&&value.matches("[A-Za-z0-9_.-]{1,128}");}
        void beans(){
            for(Tree t:tree.getTypeDecls())if(t instanceof ClassTree c){
                typeScopes.push(classScope(c));
                try{if(annAny(c.getModifiers(),ACONF,ATEST))for(Tree member:c.getMembers())if(member instanceof MethodTree method&&ann(method.getModifiers(),ABEAN)!=null&&method.getBody()!=null){
                List<? extends StatementTree> statements=method.getBody().getStatements();
                String family=null;
                if(statements.size()==1&&statements.get(0) instanceof ReturnTree r){
                    ExpressionTree exp=r.getExpression();
                    if(exp instanceof NewClassTree n&&B.equals(owner(n.getIdentifier(),Map.of(),API)))family="bcrypt";
                    if(exp instanceof MethodInvocationTree mi&&mi.getMethodSelect() instanceof MemberSelectTree select&&
                        P.equals(owner(select.getExpression(),Map.of(),API))&&select.getIdentifier().contentEquals("createDelegatingPasswordEncoder"))family="PasswordEncoder";
                }
                // An explicitly typed bean with an opaque return is still a
                // candidate. Dropping it can falsely select its known peer.
                String declaredOwner=owner(method.getReturnType(),Map.of(),API);
                if(family==null&&(PE.equals(declaredOwner)||B.equals(declaredOwner)))family="unknown";
                AnnotationTree methodProfile=ann(method.getModifiers(),APROFILE), classProfile=ann(c.getModifiers(),APROFILE);
                String mp=annString(methodProfile),cp=annString(classProfile);
                boolean profileUncertain=methodProfile!=null&&!simpleProfile(mp)||classProfile!=null&&!simpleProfile(cp)||
                    methodProfile!=null&&classProfile!=null&&!Objects.equals(mp,cp);
                String profile=methodProfile!=null?mp:cp;
                // Scope/proxy selection and annotation arguments remain
                // unverified candidates rather than runtime assumptions.
                boolean conditional=annAny(method.getModifiers(),ACOND,AQUAL,ASCOPE)||annAny(c.getModifiers(),ACOND,ASCOPE)||
                    !ann(method.getModifiers(),ABEAN).getArguments().isEmpty()||profileUncertain;
                if(family!=null)beanList.add(new Bean(method.getName().toString(),family,ann(method.getModifiers(),APRIMARY)!=null,
                    profile,conditional,ann(c.getModifiers(),ATEST)!=null));
                }}finally{typeScopes.pop();}
            }
        }
        Val injection(String qualifier){
            if(beanGraphIncomplete)return Val.injection("unknown","graph-incomplete");
            List<Bean> avail=new ArrayList<>();boolean uncertainProfile=false,conditional=false;
            for(Bean bean:beanList){
                if(bean.test)continue;
                if(qualifier!=null&&!qualifier.equals(bean.name))continue;
                if(bean.conditional){conditional=true;continue;}
                if(bean.profile!=null){if(!request.profileSupplied){uncertainProfile=true;continue;}if(!request.profiles.contains(bean.profile))continue;}
                avail.add(bean);
            }
            if(uncertainProfile)return Val.injection("unknown","profile-unknown");
            if(conditional)return Val.injection("unknown","conditional-unknown");
            if(avail.isEmpty())return Val.injection("unknown","missing");
            if(avail.size()==1){Bean x=avail.get(0);return Val.injection(x.family,qualifier!=null?"qualified-static-candidate":x.profile!=null?"synthetic-profile-candidate":"single-static-candidate");}
            List<Bean> prim=avail.stream().filter(Bean::primary).toList();
            if(qualifier==null&&prim.size()==1)return Val.injection(prim.get(0).family,"primary-static-candidate");
            return Val.injection("unknown","competing");
        }
        void analyze(){
            for(Tree item:tree.getTypeDecls())if(item instanceof ClassTree c)analyzeClass(c,Map.of());
        }
        Set<String> writtenFields(ClassTree c,Set<String> names){
            Set<String> written=new HashSet<>();
            new TreeScanner<Void,Void>(){
                void mark(Tree target){
                    String name=dotted(target);
                    if(name!=null){
                        String suffix=name.substring(name.lastIndexOf('.')+1);
                        if(names.contains(suffix))written.add(suffix);
                    }
                }
                @Override public Void visitAssignment(AssignmentTree node,Void unused){mark(node.getVariable());return super.visitAssignment(node,unused);}
                @Override public Void visitCompoundAssignment(CompoundAssignmentTree node,Void unused){mark(node.getVariable());return super.visitCompoundAssignment(node,unused);}
                @Override public Void visitUnary(UnaryTree node,Void unused){
                    if(Set.of(Tree.Kind.PREFIX_INCREMENT,Tree.Kind.PREFIX_DECREMENT,Tree.Kind.POSTFIX_INCREMENT,Tree.Kind.POSTFIX_DECREMENT).contains(node.getKind()))mark(node.getExpression());
                    return super.visitUnary(node,unused);
                }
            }.scan(c,null);return written;
        }
        // A declared List<PasswordEncoder> provides an element type,
        // not a candidate selection or a runtime order. No other generic,
        // collection implementation, wildcard or arbitrary factory is inferred.
        boolean passwordEncoderList(Tree type){
            if(!(type instanceof ParameterizedTypeTree p)||p.getTypeArguments().size()!=1)return false;
            return "java.util.List".equals(owner(p.getType(),Map.of(),Set.of("java.util.List")))&&
                PE.equals(owner(p.getTypeArguments().get(0),Map.of(),API));
        }
        boolean isStatic(VariableTree v){return v.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.STATIC);}
        boolean isFinal(VariableTree v){return v.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.FINAL);}
        Map<String,Val> staticEnvironment(Map<String,Val> fields,Map<String,VariableTree> declarations){
            Map<String,Val> env=new HashMap<>(fields);
            for(var e:declarations.entrySet())if(!isStatic(e.getValue())){
                Val old=fields.get(e.getKey());
                env.put(e.getKey(),old!=null&&(old.isInstance()||old.kind.equals("lost"))?
                    new Val("lost",null,"unknown",null,"static-context-instance-field",false):Val.unknown("static-context-instance-field"));
            }
            return env;
        }
        Map<String,Val> stableThis(Map<String,Val> fields,Map<String,VariableTree> declarations){
            Map<String,Val> out=new HashMap<>();
            for(var e:declarations.entrySet())if(isFinal(e.getValue())){
                Val value=fields.get(e.getKey());if(value!=null&&(value.kind.equals("literal")||value.isInstance()))out.put(e.getKey(),value);
            }
            return out;
        }
        void analyzeClass(ClassTree c,Map<String,Val> inheritedStatic){
            typeScopes.push(classScope(c));Set<String> priorMutable=activeMutableFields;Map<String,Val> priorStable=activeStableFields,priorStaticEnv=activeStaticEnv;boolean priorStaticContext=activeStaticContext;activeStableFields=Map.of();
            try{
            Map<String,Val> fields=new HashMap<>(inheritedStatic);Map<String,List<MethodTree>> methods=new HashMap<>();
            Map<String,VariableTree> declaredFields=new LinkedHashMap<>();
            boolean framework=annAny(c.getModifiers(),ACONF,APROP,ATEST);
            Set<String> propertyTypes=new HashSet<>();
            for(Tree t:tree.getTypeDecls())if(t instanceof ClassTree pc&&ann(pc.getModifiers(),APROP)!=null)propertyTypes.add(pc.getSimpleName().toString());
            for(Tree member:c.getMembers()){
                if(member instanceof MethodTree method){methods.computeIfAbsent(method.getName().toString(),k->new ArrayList<>()).add(method);if(ann(method.getModifiers(),ABEAN)!=null)framework=true;}
                if(member instanceof VariableTree v){
                    if(ann(v.getModifiers(),AVALUE)!=null||propertyTypes.contains(dotted(v.getType())))framework=true;
                    String name=v.getName().toString();declaredFields.put(name,v);fields.put(name,Val.unknown("forward-reference"));
                }
            }
            String classContext=ann(c.getModifiers(),ATEST)!=null?"test-only":framework?"framework-configuration":"application-or-unknown";
            Set<String> fieldWrites=writtenFields(c,declaredFields.keySet());Set<String> mutable=new HashSet<>();
            for(var entry:declaredFields.entrySet())if(!isFinal(entry.getValue())||fieldWrites.contains(entry.getKey()))mutable.add(entry.getKey());
            activeMutableFields=mutable;
            // Separate static and instance lexical phases; no class activation
            // or runtime ordering claim. Only unmodified final literal/typed
            // receiver identities survive across a block/method boundary.
            activeStaticEnv=staticEnvironment(fields,declaredFields);
            for(boolean staticPhase:new boolean[]{true,false}){
                activeStaticContext=staticPhase;
                activeStableFields=staticPhase?Map.of():stableThis(fields,declaredFields);
                Map<String,Val> env=new HashMap<>(staticPhase?activeStaticEnv:fields);
                for(Tree member:c.getMembers()){
                    if(member instanceof VariableTree v&&isStatic(v)==staticPhase){
                        String name=v.getName().toString();ExpressionTree initializer=v.getInitializer();
                        int before=rows.size();Val value=initializer==null?Val.unknown("field-unknown"):eval(initializer,env,new Context(classContext,false),methods);
                        if(initializer!=null&&potentialInvocation(initializer)&&rows.size()==before&&value.kind.equals("unknown"))reasons.add("unsupported-class-initializer");
                        boolean stable=isFinal(v)&&!fieldWrites.contains(name);
                        String declaredOwner=owner(v.getType(),Map.of(),API);
                        Val retained=stable&&(value.kind.equals("literal")||value.isInstance()&&Objects.equals(declaredOwner,value.owner))?value:
                            value.isInstance()||value.kind.equals("lost")?Val.lost():Val.unknown("field-unknown");
                        fields.put(name,retained);env.put(name,retained);
                        if(staticPhase)activeStaticEnv=staticEnvironment(fields,declaredFields);else activeStableFields=stableThis(fields,declaredFields);
                    }else if(member instanceof BlockTree block&&block.isStatic()==staticPhase){
                        int before=rows.size();
                        stmt(block,env,new Context(classContext,false),methods);
                        if(potentialInvocation(block)&&rows.size()==before&&reasons.contains("unsupported-control-flow"))reasons.add("unsupported-class-initializer");
                        // A block can assign fields or invoke arbitrary code.
                        // Do not propagate those assignments to later blocks or methods.
                        env=new HashMap<>(staticPhase?activeStaticEnv:fields);
                    }
                }
            }
            // Explicit synthetic @Value mapping is a possible configuration
            // candidate only after lexical initializers; never runtime injection.
            for(var entry:declaredFields.entrySet()){
                String name=entry.getKey();VariableTree v=entry.getValue();AnnotationTree av=ann(v.getModifiers(),AVALUE);
                if(av!=null){
                    String property=annString(av);Val value=Val.unknown("unresolved-property");
                    if(property!=null&&property.startsWith("${")&&property.endsWith("}")&&property.indexOf(':')<0){
                        String key=property.substring(2,property.length()-1);
                        String resolved=exactProperty(key);
                        if(resolved!=null)value=new Val("literal",null,null,resolved,null,true);
                    }
                    fields.put(name,value);
                }
            }
            // Only one syntactically direct constructor assignment, final field,
            // exact imported PasswordEncoder parameter, and no competing assignment.
            List<MethodTree> ctors=methods.getOrDefault("<init>",List.of());
            if(ctors.size()==1&&ctors.get(0).getBody()!=null){
                MethodTree ctor=ctors.get(0);
                for(VariableTree param:ctor.getParameters()){
                    String expectedOwner=owner(param.getType(),Map.of(),API);
                    boolean collection=passwordEncoderList(param.getType());
                    if(!collection&&(expectedOwner==null||!(PE.equals(expectedOwner)||factoryOwner(expectedOwner)||PARAM.equals(expectedOwner)||ENGINE.equals(expectedOwner))))continue;
                    for(Tree member:c.getMembers())if(member instanceof VariableTree field&&
                        field.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.FINAL)&&!isStatic(field)&&field.getInitializer()==null&&
                        (collection?passwordEncoderList(field.getType()):expectedOwner.equals(owner(field.getType(),Map.of(),API)))){
                        String name=field.getName().toString(),pn=param.getName().toString();
                        long count=ctor.getBody().getStatements().stream().filter(st->st instanceof ExpressionStatementTree et&&et.getExpression() instanceof AssignmentTree as&&
                            ("this."+name).equals(dotted(as.getVariable()))&&pn.equals(dotted(as.getExpression()))).count();
                        int[] writes={0};
                        new TreeScanner<Void,Void>(){
                            @Override public Void visitAssignment(AssignmentTree node,Void unused){String target=dotted(node.getVariable());if(("this."+name).equals(target)||name.equals(target))writes[0]++;return super.visitAssignment(node,unused);}
                        }.scan(c,null);
                        if(count==1&&writes[0]==1){
                            if(collection){
                                fields.put(name,new Val("injected-collection",PE,"unknown",null,"graph-incomplete",true));
                                reasons.add("ambiguous-injection");
                            }else if(PE.equals(expectedOwner)){
                                AnnotationTree aq=ann(param.getModifiers(),AQUAL);String q=annString(aq);
                                fields.put(name,aq!=null&&q==null?Val.injection("unknown","qualifier-unknown"):injection(q));
                            }else fields.put(name,Val.inst(expectedOwner,"unknown",true));
                        }else if(count!=0){fields.put(name,PE.equals(expectedOwner)?Val.injection("unknown","graph-incomplete"):Val.lost());reasons.add("ambiguous-injection");}
                    }
                }
            }
            if(ctors.size()>1)for(var entry:declaredFields.entrySet()){
                VariableTree field=entry.getValue();
                if(isFinal(field)&&!isStatic(field)&&field.getInitializer()==null&&PE.equals(owner(field.getType(),Map.of(),API))){
                    fields.put(entry.getKey(),Val.injection("unknown","graph-incomplete"));
                    reasons.add("ambiguous-injection");
                }
            }
            activeStaticEnv=staticEnvironment(fields,declaredFields);
            Map<String,Val> stableThis=stableThis(fields,declaredFields);
            for(Tree member:c.getMembers())if(member instanceof MethodTree method&&method.getBody()!=null){
                activeStaticContext=method.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.STATIC);
                activeStableFields=activeStaticContext?Map.of():stableThis;
                boolean bean=ann(method.getModifiers(),ABEAN)!=null;
                String ctx=annAny(method.getModifiers(),JUN,JUN4)?"test-only":classContext;
                Map<String,Val> env=new HashMap<>(activeStaticContext?activeStaticEnv:fields);
                for(VariableTree p:method.getParameters())env.put(p.getName().toString(),Val.unknown("parameter-unknown"));
                Set<String> methodTypes=new HashSet<>();
                for(TypeParameterTree p:method.getTypeParameters())methodTypes.add(p.getName().toString());
                typeScopes.push(methodTypes);
                try{block(method.getBody().getStatements(),env,new Context(ctx,bean,ann(method.getModifiers(),ACOND)!=null||ann(c.getModifiers(),ACOND)!=null),methods);}
                finally{typeScopes.pop();}
            }else if(member instanceof ClassTree nested){
                Map<String,Val> enclosing=new HashMap<>(inheritedStatic);
                for(var entry:declaredFields.entrySet())if(isStatic(entry.getValue())&&isFinal(entry.getValue())){
                    Val value=fields.get(entry.getKey());if(value!=null&&value.kind.equals("literal"))enclosing.put(entry.getKey(),value);
                }
                analyzeClass(nested,enclosing);
            }
            }finally{activeMutableFields=priorMutable;activeStableFields=priorStable;activeStaticEnv=priorStaticEnv;activeStaticContext=priorStaticContext;typeScopes.pop();}
        }
        Map<String,Object> config(Object... a){return m(a);}
        // True means every modeled continuation terminates here. Only a
        // surviving branch contributes bindings after the join. Unsupported
        // control flow is partial, never a proof of termination.
        boolean stmt(StatementTree node,Map<String,Val> env,Context ctx,Map<String,List<MethodTree>> methods){
            if(node==null)return false;
            if(node instanceof VariableTree var){String name=var.getName().toString();Val v=eval(var.getInitializer(),env,ctx,methods);env.put(name,v);}
            else if(node instanceof ExpressionStatementTree expr)eval(expr.getExpression(),env,ctx,methods);
            else if(node instanceof ReturnTree ret){eval(ret.getExpression(),env,ctx,methods);return true;}
            else if(node instanceof ThrowTree thr){eval(thr.getExpression(),env,ctx,methods);return true;}
            else if(node instanceof BlockTree block){
                Map<String,Val> inner=new HashMap<>(env);Set<String> local=new HashSet<>();
                for(var st:block.getStatements())if(st instanceof VariableTree v)local.add(v.getName().toString());else if(st instanceof ClassTree t)local.add(t.getSimpleName().toString());
                boolean terminal=block(block.getStatements(),inner,ctx,methods);
                for(String key:new ArrayList<>(env.keySet()))if(!local.contains(key)&&inner.containsKey(key))env.put(key,inner.get(key));
                return terminal;
            }else if(node instanceof IfTree branch){
                Val test=eval(branch.getCondition(),env,ctx,methods);
                if(test.literal instanceof Boolean b)return stmt(b?branch.getThenStatement():branch.getElseStatement(),env,ctx,methods);
                Map<String,Val> l=new HashMap<>(env),r=new HashMap<>(env),priorStable=activeStableFields;
                boolean leftTerminal=stmt(branch.getThenStatement(),l,ctx,methods);Map<String,Val> leftStable=activeStableFields;
                activeStableFields=priorStable;
                boolean rightTerminal=stmt(branch.getElseStatement(),r,ctx,methods);Map<String,Val> rightStable=activeStableFields;
                if(leftTerminal&&rightTerminal){activeStableFields=priorStable;return true;}
                if(leftTerminal||rightTerminal){
                    Map<String,Val> surviving=leftTerminal?r:l;
                    for(String n:new ArrayList<>(env.keySet()))env.put(n,surviving.get(n));
                    activeStableFields=leftTerminal?rightStable:leftStable;return false;
                }
                for(String n:new ArrayList<>(env.keySet()))env.put(n,join(l.get(n),r.get(n)));
                Map<String,Val> stableJoin=new HashMap<>();
                for(String n:priorStable.keySet())stableJoin.put(n,join(leftStable.get(n),rightStable.get(n)));
                activeStableFields=stableJoin;
            }else if(node instanceof TryTree guarded&&guarded.getResources().isEmpty()&&guarded.getCatches().isEmpty()&&guarded.getFinallyBlock()!=null){
                // A finally clause executes on modeled normal and abrupt
                // continuations. With arbitrary effects before it, throwing
                // paths may observe a different state, so do not transfer
                // post-try bindings as definite.
                List<? extends StatementTree> statements=guarded.getBlock().getStatements();
                boolean simple=statements.isEmpty()||statements.size()==1&&
                    (statements.get(0) instanceof ReturnTree ret&&(ret.getExpression()==null||ret.getExpression() instanceof LiteralTree)||
                     statements.get(0) instanceof ThrowTree thr&&thr.getExpression() instanceof LiteralTree);
                boolean beforeTerminal=stmt(guarded.getBlock(),env,ctx,methods);
                if(!simple){
                    reasons.add("unsupported-control-flow");
                    env.replaceAll((k,v)->v.isInstance()||v.kind.equals("lost")?Val.lost():Val.unknown("control-flow-unknown"));
                    Map<String,Val> widened=new HashMap<>(activeStableFields);
                    widened.replaceAll((k,v)->v.isInstance()||v.kind.equals("lost")?Val.lost():Val.unknown("control-flow-unknown"));
                    activeStableFields=widened;
                }
                boolean finallyTerminal=stmt(guarded.getFinallyBlock(),env,ctx,methods);
                return beforeTerminal||finallyTerminal;
            }else if(node instanceof ClassTree localClass){env.put(localClass.getSimpleName().toString(),Val.unknown("local-type-shadow"));if(potentialInvocation(localClass))reasons.add("unsupported-local-class");}
            else if(node instanceof EmptyStatementTree){}else {reasons.add("unsupported-control-flow");env.replaceAll((k,v)->v.isInstance()?Val.lost():Val.unknown("control-flow-unknown"));}
            return false;
        }
        Val join(Val a,Val b){
            if(Objects.equals(a,b)&&(a==b||a==null||!a.isInstance()))return a==null?Val.unknown("conflict"):a;
            return a!=null&&(a.isInstance()||a.kind.equals("lost"))||b!=null&&(b.isInstance()||b.kind.equals("lost"))?Val.lost():Val.unknown("conflict");
        }
        boolean block(List<? extends StatementTree> ss,Map<String,Val> env,Context ctx,Map<String,List<MethodTree>> methods){
            for(StatementTree s:ss)if(stmt(s,env,ctx,methods))return true;
            return false;
        }
        Val eval(ExpressionTree node,Map<String,Val> env,Context ctx,Map<String,List<MethodTree>> methods){
            if(node==null)return Val.unknown("dynamic");
            if(node instanceof LiteralTree lit)return Val.lit(lit.getValue());
            if(node instanceof IdentifierTree id){
                String name=id.getName().toString();
                Val value=env.get(name);
                if(value==null){
                    Set<String> owners=staticImports.getOrDefault(name,Set.of());
                    if(staticWildcard.isEmpty()&&owners.size()==1&&owners.contains(C)&&!exactDeclared.contains(C)&&Set.of("ENCRYPT_MODE","DECRYPT_MODE").contains(name))
                        return Val.lit(name.equals("ENCRYPT_MODE")?1:2);
                    value=Val.unknown("dynamic");
                }
                if("static-context-instance-field".equals(value.reason))reasons.add("static-context-instance-field");
                return value;
            }
            if(node instanceof ParenthesizedTree p)return eval(p.getExpression(),env,ctx,methods);
            if(node instanceof ConditionalExpressionTree choice){
                Val cond=eval(choice.getCondition(),env,ctx,methods);
                if(cond.literal instanceof Boolean b)
                    return eval(b?choice.getTrueExpression():choice.getFalseExpression(),env,ctx,methods);
                ExpressionTree left=choice.getTrueExpression(),right=choice.getFalseExpression();
                // Two equal literal values are stable without evaluating
                // either arm. Competing dynamic/effectful arms stay unknown.
                if(left instanceof LiteralTree a&&right instanceof LiteralTree b){
                    Object x=a.getValue(),y=b.getValue();
                    if(Objects.equals(x,y))return Val.lit(x);
                    return Val.unknown("conflict");
                }
                reasons.add("unsupported-expression");
                env.replaceAll((k,v)->v.isInstance()||v.kind.equals("lost")?Val.lost():Val.unknown("control-flow-unknown"));
                Map<String,Val> widened=new HashMap<>(activeStableFields);
                widened.replaceAll((k,v)->v.isInstance()||v.kind.equals("lost")?Val.lost():Val.unknown("control-flow-unknown"));
                activeStableFields=widened;return Val.unknown("dynamic");
            }
            if(node instanceof MemberSelectTree ms){
                String name=dotted(ms);if(name!=null&&name.startsWith("this.")){if(activeStaticContext){reasons.add("static-context-instance-field");return Val.unknown("static-context-instance-field");}return activeStableFields.getOrDefault(name.substring(5),Val.unknown("field-unknown"));}
                if(C.equals(owner(ms.getExpression(),env,API))&&Set.of("ENCRYPT_MODE","DECRYPT_MODE").contains(ms.getIdentifier().toString()))return Val.lit(ms.getIdentifier().contentEquals("ENCRYPT_MODE")?1:2);
                if(potentialInvocation(ms.getExpression()))reasons.add("unsupported-expression");
                return Val.unknown(ctx.type.equals("framework-configuration")&&springFile?"unresolved-property-mapping":"dynamic");
            }
            if(node instanceof AssignmentTree as){
                Val value=eval(as.getExpression(),env,ctx,methods);
                String name=dotted(as.getVariable());if(name!=null&&name.startsWith("this.")){if(activeStaticContext)reasons.add("static-context-instance-field");return value;}
                if(name!=null&&env.containsKey(name)){Val old=env.get(name);if("static-context-instance-field".equals(old.reason)){reasons.add("static-context-instance-field");return value;}if((old.isInstance()||old.kind.equals("lost"))&&!value.isInstance())value=Val.lost();env.put(name,value);}
                else {reasons.add("unsupported-assignment");env.replaceAll((k,v)->v.isInstance()?Val.lost():v);}
                return value;
            }
            if(node instanceof NewArrayTree arr){
                if(arr.getInitializers()==null)return Val.unknown("dynamic");
                List<Object> vals=new ArrayList<>();List<Val> values=new ArrayList<>();boolean closed=true;
                for(ExpressionTree e:arr.getInitializers()){Val x=eval(e,env,ctx,methods);values.add(x);if(!x.kind.equals("literal"))closed=false;else vals.add(x.literal);}
                if(!closed){invalidateEscapes(values,arr.getInitializers(),env);if(potentialInvocation(arr))reasons.add("unsupported-expression");return Val.unknown("dynamic");}
                return Val.lit(vals);
            }
            if(node instanceof NewClassTree n){
                List<Val> args=n.getArguments().stream().map(a->eval(a,env,ctx,methods)).toList();
                if(n.getClassBody()!=null){invalidateEscapes(args,n.getArguments(),env);reasons.add("anonymous-class-unsupported");return Val.unknown("dynamic");}
                String who=owner(n.getIdentifier(),env,API);
                if(RAND.equals(who)){row(n,"SecureRandom",RAND,"constructor","definite",ctx,config("algorithmStatus","unspecified"));return Val.inst(RAND,"SecureRandom",false);}
                if(PARAM.equals(who)){row(n,"TLS",PARAM,"constructor","definite",ctx,config());return Val.inst(PARAM,"TLS",false);}
                if(B.equals(who)){Map<String,Object> cfg=config();if(ctx.bean&&ctx.conditional)cfg.put("activation","unknown");row(n,"bcrypt",B,ctx.bean?"bean-declaration":"constructor","definite",ctx,cfg);return Val.inst(B,"bcrypt",false);}
                invalidateEscapes(args,n.getArguments(),env);return Val.unknown("dynamic");
            }
            if(node instanceof MethodInvocationTree call)return call(call,env,ctx,methods);
            if(node instanceof SwitchExpressionTree sw){
                Val selector=eval(sw.getExpression(),env,ctx,methods);
                if(selector.kind.equals("literal")&&(selector.literal instanceof String||selector.literal instanceof Integer||selector.literal instanceof Character)){
                    Val selected=null,otherwise=null;Set<Object> labels=new HashSet<>();boolean valid=true;
                    for(CaseTree branch:sw.getCases()){
                        if(branch.getCaseKind()!=CaseTree.CaseKind.RULE||!(branch.getBody() instanceof LiteralTree value)){valid=false;break;}
                        Val result=Val.lit(value.getValue());
                        // Treat only literal selectors and one explicit default;
                        // no guarded labels, patterns, fall-through or execution.
                        if(branch.getLabels().size()==1&&branch.getLabels().get(0).getKind()==Tree.Kind.DEFAULT_CASE_LABEL){
                            if(otherwise!=null){valid=false;break;}otherwise=result;continue;
                        }
                        if(branch.getExpressions().isEmpty()||branch.getExpressions().size()!=branch.getLabels().size()){valid=false;break;}
                        for(ExpressionTree key:branch.getExpressions()){
                            if(!(key instanceof LiteralTree lit)||lit.getValue()==null||
                               !lit.getValue().getClass().equals(selector.literal.getClass())||!labels.add(lit.getValue())){valid=false;break;}
                            if(Objects.equals(lit.getValue(),selector.literal))selected=result;
                        }
                        if(!valid)break;
                    }
                    Val result=selected==null?otherwise:selected;
                    if(valid&&result!=null)return new Val("literal",null,null,result.literal,null,selector.possible);
                }
                if(potentialInvocation(sw))reasons.add("unsupported-expression");
                return Val.unknown("dynamic");
            }
            if(node instanceof TypeCastTree cast){eval(cast.getExpression(),env,ctx,methods);return Val.unknown("cast-unresolved");}
            // Do not guess arbitrary operators/conditional expressions or execute user code.
            // AST-only coverage guard: do not issue a finding or infer binding,
            // but identify potentially missed operation sites as partial.
            if(potentialInvocation(node))reasons.add("unsupported-expression");
            return Val.unknown("dynamic");
        }
        static boolean factoryOwner(String who){return Set.of(C,SG,KP,KA,MD,MAC,SKF,RAND,TLS).contains(who);}
        static String string(Val v){return v!=null&&v.kind.equals("literal")&&v.literal instanceof String s?s:null;}
        Val factory(MethodInvocationTree call,String who,List<Val> args,Context ctx){
            Val av=args.isEmpty()?Val.unknown("dynamic"):args.get(0);
            String a=string(av),family="unknown",api=who+".getInstance";Map<String,Object> cfg=config();
            if(a!=null){
                if(who.equals(C)){
                    if(Set.of("AES/GCM/NoPadding","AES/CBC/PKCS5Padding","AES/ECB/PKCS5Padding","AES/CTR/NoPadding").contains(a)){
                        String[] parts=a.split("/");family="AES";cfg.putAll(config("algorithm","AES","mode",parts[1],"padding",parts[2],"providerSelection",args.size()==2?"specified-unverified":"unspecified"));
                    }else if(a.equals("AES")){family="AES";cfg.putAll(config("algorithm","AES","mode","unknown","providerSelection",args.size()==2?"specified-unverified":"unspecified"));}
                }else if(who.equals(SG)){
                    if(a.equals("SHA256withRSA")){family="RSA";cfg.put("digest","SHA-256");}
                    else if(a.equals("Ed25519")||a.equals("Ed448"))family=a;
                    else if(a.equals("SHA256withECDSA")||a.equals("SHA384withECDSA")){family="ECDSA";cfg.put("digest",a.equals("SHA384withECDSA")?"SHA-384":"SHA-256");}
                }else if(who.equals(KP)&&Set.of("RSA","EC","Ed25519","Ed448","X25519","X448","DSA").contains(a))family=a;
                else if(who.equals(KA)&&Set.of("X25519","X448","ECDH","DH").contains(a))family=a;
                else if(who.equals(MD)&&Set.of("SHA-224","SHA-256","SHA-512","SHA-384","SHA-1","MD5","SHA3-256").contains(a))family=a;
                else if(who.equals(MAC)&&Set.of("HmacSHA256","HmacSHA512","HmacSHA1").contains(a))family=a.replace("HmacSHA","HMAC-SHA");
                else if(who.equals(SKF)&&a.equals("PBKDF2WithHmacSHA256")){family="PBKDF2";cfg.put("digest","SHA-256");}
                else if(who.equals(RAND)&&Set.of("DRBG","SHA1PRNG","NativePRNG").contains(a)){family="SecureRandom";cfg.put("algorithm",a);}
                else if(who.equals(TLS)&&Set.of("TLS","TLSv1.3","TLSv1.2","TLSv1.1","TLSv1").contains(a)){family="TLS";cfg.put("protocol",a);}
            }
            boolean invalid=args.isEmpty()||args.size()>2||av.kind.equals("literal")&&!(av.literal instanceof String)||
                args.size()==2&&args.get(1).kind.equals("literal")&&!(args.get(1).literal instanceof String);
            boolean dynamicProvider=args.size()==2&&!invalid&&string(args.get(1))==null;
            if(invalid){family="unknown";cfg.clear();cfg.put("algorithmStatus","unresolved-overload");}
            else if(family.equals("unknown"))cfg.put("algorithmStatus",a!=null?"unrecognized":av.reason!=null&&Set.of("conflict","unresolved-property","unresolved-property-mapping","forward-reference").contains(av.reason)?av.reason:"dynamic");
            if(args.size()==2&&!who.equals(C)&&!family.equals("unknown"))cfg.put("providerSelection","specified-unverified");
            if(dynamicProvider&&!family.equals("unknown"))cfg.put("providerOverload","unknown");
            boolean possible=av.possible||dynamicProvider||args.size()==2&&args.get(1).possible;
            String certainty=family.equals("unknown")?"unknown":possible?"possible":"definite";
            row(call,family,api,"factory",certainty,ctx,cfg);
            if(request.canonicalAnchors&&TLS.equals(who))
                return new Val("instance",who,family,cfg.get("protocol"),null,possible);
            return Val.inst(who,family,possible);
        }
        static final Set<String> KNOWN_OPERATIONS=Set.of("doFinal","init","initSign","initVerify","sign","verify","initialize","generateKeyPair","doPhase","generateSecret","update","digest","nextBytes","setSeed","getSocketFactory","getDefaultSSLParameters","getSupportedSSLParameters","createSSLEngine","getSSLParameters","setSSLParameters","setUseClientMode","setProtocols","setEndpointIdentificationAlgorithm","setCipherSuites","setNeedClientAuth","setWantClientAuth","encode","matches","build");
        boolean potentialInvocation(Tree root){
            if(root==null)return false;
            return Boolean.TRUE.equals(new TreeScanner<Boolean,Void>(){
                @Override public Boolean reduce(Boolean a,Boolean b){return Boolean.TRUE.equals(a)||Boolean.TRUE.equals(b);}
                @Override public Boolean visitMethodInvocation(MethodInvocationTree t,Void v){
                    String name=t.getMethodSelect() instanceof MemberSelectTree m?m.getIdentifier().toString():
                        t.getMethodSelect() instanceof IdentifierTree id?id.getName().toString():"";
                    if(KNOWN_OPERATIONS.contains(name)||Set.of("getInstance","getDefault","withJwkSetUri","createDelegatingPasswordEncoder").contains(name))return true;
                    return super.visitMethodInvocation(t,v);
                }
                @Override public Boolean visitMemberReference(MemberReferenceTree t,Void v){
                    String name=t.getName().toString();
                    if(KNOWN_OPERATIONS.contains(name)||Set.of("getInstance","getDefault","withJwkSetUri","createDelegatingPasswordEncoder").contains(name))return true;
                    return super.visitMemberReference(t,v);
                }
                @Override public Boolean visitNewClass(NewClassTree t,Void v){
                    String name=dotted(t.getIdentifier());
                    if(name!=null&&API.stream().anyMatch(o->o.equals(name)||o.endsWith("."+name)))return true;
                    return super.visitNewClass(t,v);
                }
            }.scan(root,null));
        }
        Val call(MethodInvocationTree call,Map<String,Val> env,Context ctx,Map<String,List<MethodTree>> methods){
            ExpressionTree select=call.getMethodSelect();String name,who=null;Val recv=Val.unknown("dynamic");
            List<Val> args=new ArrayList<>();
            if(select instanceof MemberSelectTree mem){
                name=mem.getIdentifier().toString();who=owner(mem.getExpression(),env,API);
                if(who==null)recv=eval(mem.getExpression(),env,ctx,methods);
            }else if(select instanceof IdentifierTree id){
                name=id.getName().toString();
                if(!methods.containsKey(name)&&!env.containsKey(name)){
                    Set<String> owners=staticImports.getOrDefault(name,Set.of());
                    if(owners.size()==1&&staticWildcard.isEmpty()&&API.contains(owners.iterator().next())&&!exactDeclared.contains(owners.iterator().next()))who=owners.iterator().next();
                    else if(name.equals("getInstance")&&(owners.stream().anyMatch(o->API.contains(o)&&!exactDeclared.contains(o))||staticWildcard.stream().anyMatch(o->API.contains(o)&&!exactDeclared.contains(o)))){for(var a:call.getArguments())eval(a,env,ctx,methods);row(call,"unknown","unknown","factory","unknown",ctx,config());return Val.unknown("dynamic");}
                }
            }else return Val.unknown("dynamic");
            for(ExpressionTree arg:call.getArguments())args.add(eval(arg,env,ctx,methods));
            if(who!=null&&name.equals("getInstance")&&factoryOwner(who))return factory(call,who,args,ctx);
            if(who==null&&select instanceof MemberSelectTree mem&&name.equals("getInstance")&&dotted(mem.getExpression())!=null&&
                wildcard.size()>1&&!shadowedType(dotted(mem.getExpression()))&&!env.containsKey(dotted(mem.getExpression()))&&
                API.stream().anyMatch(x->x.endsWith("."+dotted(mem.getExpression()))&&wildcard.contains(x.substring(0,x.lastIndexOf('.'))))){
                row(call,"unknown","unknown","factory","unknown",ctx,config());return Val.unknown("dynamic");
            }
            if(TLS.equals(who)&&name.equals("getDefault")&&args.isEmpty()){row(call,"TLS",TLS+".getDefault","factory","definite",ctx,config("protocolStatus","unknown"));return Val.inst(TLS,"TLS",false);}
            if(P.equals(who)&&name.equals("createDelegatingPasswordEncoder")&&args.isEmpty()){
                row(call,"PasswordEncoder",P+"."+name,ctx.bean?"bean-declaration":"factory","definite",ctx,config("algorithmStatus","delegating-unknown"));return Val.inst(PE,"unknown",true);
            }
            if(JWT.equals(who)&&name.equals("withJwkSetUri")&&args.size()==1){
                row(call,"JWT",JWT+"."+name,"builder","definite",ctx,config("endpointStatus",string(args.get(0))==null?"dynamic":"specified-unverified"));return Val.inst(JWT,"JWT",true);
            }
            if(who==null&&recv.kind.equals("injected-collection")&&name.equals("get")&&args.size()==1){
                // List element association is unknown, even if index is literal.
                // Do not infer order/provider from source declaration names.
                Val index=args.get(0);
                if(index.kind.equals("literal")&&!(index.literal instanceof Integer))return Val.unknown("dynamic");
                return Val.injection("unknown","graph-incomplete");
            }
            if(who==null&&recv.kind.equals("injected")&&Set.of("encode","matches").contains(name)){
                boolean arity=name.equals("encode")?args.size()==1:args.size()==2;
                Map<String,Object> cfg=config("selection",recv.reason);
                if(!arity)cfg.put("operationStatus","unresolved-overload");
                row(call,recv.family,PE+"."+name,name.equals("encode")?"password-encoding":"password-verification",!arity||recv.family.equals("unknown")?"unknown":"possible",new Context("framework-injection",false),cfg);return Val.unknown("dynamic");
            }
            if(who==null&&recv.kind.equals("instance")){
                String o=recv.owner,f=recv.family,role=null;Map<String,Object> cfg=config();
                if(C.equals(o)){
                    if(name.equals("init")){
                        role="initialize";
                        // JCE ENCRYPT_MODE=1 and DECRYPT_MODE=2. Bound named
                        // constants are represented by their integer values;
                        // text resembling a constant is never direction authority.
                        if(!args.isEmpty()&&args.get(0).kind.equals("literal")&&args.get(0).literal instanceof Integer mode&&(mode==1||mode==2))
                            cfg.put("direction",mode==1?"encrypt":"decrypt");
                        else cfg.put("directionStatus","unknown");
                    }
                    else if(Set.of("doFinal","update").contains(name))role=name.equals("doFinal")?"operation":"update";
                }else if(SG.equals(o)){role=switch(name){case "initSign","initVerify"->"initialize";case "sign"->"signing";case "verify"->"verification";case "update"->"update";default->null;};if(name.equals("initSign"))cfg.put("purpose","sign");if(name.equals("initVerify"))cfg.put("purpose","verify");}
                else if(KP.equals(o)){if(name.equals("initialize")){role="initialize";if(!args.isEmpty()&&args.get(0).literal instanceof Integer bits&&bits>=512&&bits<=65536)cfg.put("literalKeySizeBits",bits);}else if(name.equals("generateKeyPair"))role="key-generation";}
                else if(KA.equals(o))role=switch(name){case "init"->"initialize";case "doPhase"->"key-agreement-phase";case "generateSecret"->"key-agreement";default->null;};
                else if(MD.equals(o))role=switch(name){case "update"->"update";case "digest"->"digest";default->null;};
                else if(MAC.equals(o))role=switch(name){case "init"->"initialize";case "update"->"update";case "doFinal"->"mac";default->null;};
                else if(SKF.equals(o)&&name.equals("generateSecret"))role="key-derivation";
                else if(RAND.equals(o))role=switch(name){case "nextBytes"->"random-bytes";case "setSeed"->"configure";default->null;};
                else if(TLS.equals(o))role=switch(name){case "init"->"initialize";case "getSocketFactory","getDefaultSSLParameters","getSupportedSSLParameters","createSSLEngine"->"factory-reference";default->null;};
                else if(request.canonicalAnchors&&SOCKET_FACTORY.equals(o)&&name.equals("createSocket")){
                    role="factory-reference";
                    if(recv.literal instanceof String protocol)cfg.put("protocol",protocol);
                    else cfg.put("protocolStatus","unknown");
                }else if(PARAM.equals(o)){
                    if(Set.of("setProtocols","setEndpointIdentificationAlgorithm","setCipherSuites","setNeedClientAuth","setWantClientAuth").contains(name)){
                        role="configure";
                        if(args.size()==1){
                            Val arg=args.get(0);
                            switch(name){
                                case "setProtocols" -> {if(arg.literal instanceof List<?> ls&&ls.stream().allMatch(x->x instanceof String&&Set.of("TLSv1.3","TLSv1.2","TLSv1.1","TLSv1").contains(x)))cfg.put("protocols",ls); else cfg.put("protocolsStatus","unknown");}
                                case "setEndpointIdentificationAlgorithm" -> {
                                    String endpoint=string(arg);
                                    cfg.put("endpointIdentification",arg.kind.equals("literal")&&arg.literal==null||"".equals(endpoint)?"disabled":
                                        "HTTPS".equals(endpoint)||"LDAPS".equals(endpoint)?endpoint:"unknown");
                                }
                                case "setCipherSuites" -> {if(arg.literal instanceof List<?> ls&&ls.stream().allMatch(x->x instanceof String&&TLS_SUITES.contains(x)))cfg.put("cipherSuites",ls);else cfg.put("cipherSuitesStatus","unknown");}
                                case "setNeedClientAuth" -> cfg.put("needClientAuth",arg.literal instanceof Boolean b?b:"unknown");
                                case "setWantClientAuth" -> cfg.put("wantClientAuth",arg.literal instanceof Boolean b?b:"unknown");
                            }
                        }
                    }
                }else if(ENGINE.equals(o)){
                    role=switch(name){case "getSSLParameters"->"factory-reference";case "setSSLParameters","setUseClientMode"->"configure";default->null;};
                    if(args.size()==1&&name.equals("setSSLParameters"))cfg.put("parametersStatus",args.get(0).isInstance()&&PARAM.equals(args.get(0).owner)?"bound-source":"unknown");
                    if(args.size()==1&&name.equals("setUseClientMode"))cfg.put("clientMode",args.get(0).literal instanceof Boolean b?b:"unknown");
                }else if(JWT.equals(o)&&name.equals("build"))role=ctx.bean?"bean-declaration":"configuration";
                if(role!=null){
                    boolean validArity=receiverArity(o,name,args.size());
                    if(!validArity){cfg.clear();cfg.put("operationStatus","unresolved-overload");}
                    row(call,f,o+"."+name,role,!validArity||f.equals("unknown")||"unknown".equals(cfg.get("directionStatus"))?"unknown":recv.possible?"possible":"definite",ctx,cfg);
                    if(validArity&&TLS.equals(o)&&Set.of("getDefaultSSLParameters","getSupportedSSLParameters").contains(name))return Val.inst(PARAM,"TLS",recv.possible);
                    if(validArity&&TLS.equals(o)&&name.equals("createSSLEngine"))return Val.inst(ENGINE,"TLS",recv.possible);
                    if(validArity&&request.canonicalAnchors&&TLS.equals(o)&&name.equals("getSocketFactory"))
                        return new Val("instance",SOCKET_FACTORY,recv.family,recv.literal,null,recv.possible);
                    if(validArity&&ENGINE.equals(o)&&name.equals("getSSLParameters"))return Val.inst(PARAM,"TLS",recv.possible);
                    return Val.unknown("dynamic");
                }
            }
            if(who==null&&recv.kind.equals("lost")&&(KNOWN_OPERATIONS.contains(name)||request.canonicalAnchors&&name.equals("createSocket"))){row(call,"unknown","unknown","operation","unknown",ctx,config());return Val.unknown("dynamic");}
            if(select instanceof IdentifierTree&&methods.containsKey(name)){
                List<MethodTree> allChoices=methods.get(name);
                // For zero-argument calls preserve ambiguity if an overload
                // might be varargs. A unique exact arity (no varargs) is safe.
                boolean maybeVarargs=allChoices.stream().anyMatch(t->t.getParameters().stream().anyMatch(p->p.toString().contains("...")));
                List<MethodTree> choices=maybeVarargs?allChoices:allChoices.stream().filter(t->t.getParameters().size()==args.size()).toList();
                if(!maybeVarargs&&choices.size()==1&&choices.get(0).getModifiers().getFlags().contains(javax.lang.model.element.Modifier.STATIC)&&choices.get(0).getParameters().size()==args.size()&&choices.get(0).getBody()!=null&&
                    choices.get(0).getBody().getStatements().size()==1&&choices.get(0).getBody().getStatements().get(0) instanceof ReturnTree ret&&
                    ret.getExpression() instanceof MethodInvocationTree mi&&mi.getMethodSelect() instanceof MemberSelectTree ms&&
                    ms.getIdentifier().contentEquals("getInstance")&&owner(ms.getExpression(),Map.of(),API)!=null&&
                    owner(ms.getExpression(),Map.of(),API).equals(owner(choices.get(0).getReturnType(),Map.of(),API))&&
                    helperUnshadowed(choices.get(0),ms.getExpression())&&
                    (args.isEmpty()||(allChoices.size()==1&&mi.getArguments().stream().allMatch(a->a instanceof LiteralTree)))){
                    boolean old=emitting,oldStatic=activeStaticContext;Map<String,Val> oldFields=activeStableFields;
                    emitting=false;activeStaticContext=true;activeStableFields=Map.of();
                    try{
                        Val result=eval(ret.getExpression(),new HashMap<>(activeStaticEnv),ctx,Map.of());
                        // Parameter-bearing helpers have only source-level
                        // selection (no overload type checking). No argument
                        // is replayed or used to derive a factory parameter.
                        return !args.isEmpty()&&result.isInstance()?Val.inst(result.owner,result.family,true):result;
                    }
                    finally{emitting=old;activeStaticContext=oldStatic;activeStableFields=oldFields;}
                }
                if(!allChoices.isEmpty()){
                    invalidateEscapes(args,call.getArguments(),env);
                    invalidateMutableFields(env);return Val.lost();
                }
            }
            if(name.equals("invoke")&&select instanceof MemberSelectTree mem&&reflectionChain(mem.getExpression(),env)){
                row(call,"unknown","unknown","operation","unsupported",ctx,config());reasons.add("reflection-unsupported");
            }
            List<Val> possibleEscapes=new ArrayList<>(args);possibleEscapes.add(recv);
            invalidateEscapes(possibleEscapes,call.getArguments(),env);
            if(recv.isInstance())reasons.add("receiver-escape");
            invalidateMutableFields(env);
            return Val.unknown("dynamic");
        }
        void invalidateMutableFields(Map<String,Val> env){
            env.replaceAll((n,v)->activeMutableFields.contains(n)&&!"static-context-instance-field".equals(v.reason)?v.isInstance()||v.kind.equals("lost")?Val.lost():Val.unknown("field-unknown"):v);
        }
        void invalidateEscapes(List<Val> values,List<? extends ExpressionTree> expressions,Map<String,Val> env){
            // Calls to opaque functions cannot preserve escaped receivers,
            // but independent constructions (even of the same algorithm) do
            // not share object identity. A branch-lost reference is different:
            // it may alias any tracked object, so widen conservatively.
            Set<Val> escaped=Collections.newSetFromMap(new IdentityHashMap<>());
            boolean[] ambiguous={false};
            java.util.function.Consumer<Val> collect=v->{
                if(v==null)return;
                if(v.isInstance())escaped.add(v);
                else if(v.kind.equals("lost"))ambiguous[0]=true;
            };
            values.forEach(collect);
            for(ExpressionTree arg:expressions)new TreeScanner<Void,Void>(){
                @Override public Void visitIdentifier(IdentifierTree id,Void unused){collect.accept(env.get(id.getName().toString()));return null;}
                @Override public Void visitMemberSelect(MemberSelectTree mem,Void unused){
                    if("this".equals(dotted(mem.getExpression())))collect.accept(activeStableFields.get(mem.getIdentifier().toString()));
                    return super.visitMemberSelect(mem,unused);
                }
            }.scan(arg,null);
            java.util.function.Predicate<Val> affected=v->v.isInstance()&&(ambiguous[0]||escaped.contains(v));
            if(env.values().stream().anyMatch(affected)||activeStableFields.values().stream().anyMatch(affected)){
                java.util.function.Function<Val,Val> lose=v->affected.test(v)?Val.lost():v;
                env.replaceAll((n,v)->lose.apply(v));
                Map<String,Val> retained=new HashMap<>(activeStableFields);
                retained.replaceAll((n,v)->lose.apply(v));activeStableFields=retained;
                reasons.add("receiver-escape");
            }
        }
        boolean helperUnshadowed(MethodTree method,Tree receiver){
            String q=dotted(receiver),ret=dotted(method.getReturnType());
            if(q==null||ret==null)return false;
            String first=q.split("\\.",2)[0],returnFirst=ret.split("\\.",2)[0];
            return method.getParameters().stream().noneMatch(p->p.getName().contentEquals(first))&&
                method.getTypeParameters().stream().noneMatch(t->t.getName().contentEquals(first)||t.getName().contentEquals(returnFirst));
        }
        static final Set<String> TLS_SUITES=Set.of("TLS_AES_128_GCM_SHA256","TLS_AES_256_GCM_SHA384","TLS_CHACHA20_POLY1305_SHA256");
        boolean receiverArity(String owner,String name,int n){
            return switch(owner){
                case SOCKET_FACTORY -> name.equals("createSocket")&&(n==0||n==2||n==3||n==4);
                case C -> switch(name){case "init"->n>=2&&n<=4;case "doFinal"->n<=5;case "update"->n>=1&&n<=5;default->false;};
                case SG -> switch(name){case "initSign"->n==1||n==2;case "initVerify"->n==1;case "sign"->n==0||n==3;case "verify"->n==1||n==3;case "update"->n==1||n==3;default->false;};
                case KP -> name.equals("initialize")?n==1||n==2:name.equals("generateKeyPair")&&n==0;
                case KA -> switch(name){case "init"->n>=1&&n<=3;case "doPhase"->n==2;case "generateSecret"->n<=2;default->false;};
                case MD -> name.equals("update")?n==1||n==3:name.equals("digest")&&(n==0||n==1||n==3);
                case MAC -> switch(name){case "init"->n==1||n==2;case "update"->n==1||n==3;case "doFinal"->n<=2;default->false;};
                case SKF -> name.equals("generateSecret")&&n==1;
                case RAND -> name.equals("nextBytes")?n==1||n==2:name.equals("setSeed")&&n==1;
                case TLS -> switch(name){case "init"->n==3;case "getSocketFactory","getDefaultSSLParameters","getSupportedSSLParameters"->n==0;case "createSSLEngine"->n==0||n==2;default->false;};
                case PARAM -> Set.of("setProtocols","setEndpointIdentificationAlgorithm","setCipherSuites","setNeedClientAuth","setWantClientAuth").contains(name)&&n==1;
                case ENGINE -> name.equals("getSSLParameters")?n==0:Set.of("setSSLParameters","setUseClientMode").contains(name)&&n==1;
                case JWT -> name.equals("build")&&n==0;
                default -> false;
            };
        }
        boolean reflectionChain(ExpressionTree node,Map<String,Val> env){
            if(node instanceof MethodInvocationTree mi&&mi.getMethodSelect() instanceof MemberSelectTree ms){
                return ms.getIdentifier().contentEquals("forName")&&"Class".equals(dotted(ms.getExpression()))&&!env.containsKey("Class")&&!shadowedType("Class")||reflectionChain(ms.getExpression(),env);
            }return false;
        }
    }
    static Map<String,Object> file(InputFile f,String status,Collection<String> reasons,List<?> rows){
        return m("ordinal",f.ordinal,"sha256",f.sha,"status",status,"reasonCodes",reasons,"observations",rows);
    }
    static Map<String,Object> result(Request request){
        JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();
        if(compiler==null)return m("version",request.canonicalAnchors?2:1,"status","parser-unavailable","files",request.files.stream().map(f->file(f,"parser-unavailable",List.of("compiler-unavailable"),List.of())).toList());
        DiagnosticCollector<JavaFileObject> diagnostics=new DiagnosticCollector<>();
        List<CompilationUnitTree> units=new ArrayList<>();List<Map<String,Object>> output=new ArrayList<>();
        Map<URI,InputFile> inputs=new HashMap<>();for(InputFile f:request.files)inputs.put(f.toUri(),f);
        try(StandardJavaFileManager fm=compiler.getStandardFileManager(diagnostics,Locale.ROOT,StandardCharsets.UTF_8)){
            // Only parse. No attribution, analysis, annotation processing, or code generation.
            JavacTask task=(JavacTask)compiler.getTask(Writer.nullWriter(),fm,diagnostics,List.of("-proc:none","-implicit:none","--class-path",".","--source-path","."),null,request.files);
            for(CompilationUnitTree unit:task.parse())units.add(unit);
            SourcePositions positions=Trees.instance(task).getSourcePositions();
            Set<URI> errors=new HashSet<>();boolean globalError=false;
            for(Diagnostic<? extends JavaFileObject> d:diagnostics.getDiagnostics())if(d.getKind()==Diagnostic.Kind.ERROR){if(d.getSource()==null)globalError=true;else errors.add(d.getSource().toUri());}
            Map<String,Set<String>> packageTopNames=new HashMap<>();Set<String> exact=new HashSet<>(),topExact=new HashSet<>(),duplicate=new HashSet<>();Map<URI,String> reject=new HashMap<>();
            Map<URI,CompilationUnitTree> byFile=new HashMap<>();
            for(CompilationUnitTree unit:units){
                URI uri=unit.getSourceFile().toUri();if(!inputs.containsKey(uri)||byFile.put(uri,unit)!=null)throw new Fail("invalid-parser-response");
                if(globalError||errors.contains(uri)){reject.put(uri,"parse-error");continue;}
                try{new Budget().scan(unit,null);}catch(Fail e){reject.put(uri,e.reason);continue;}
                String pkg=unit.getPackageName()==null?"":unit.getPackageName().toString();
                for(Tree item:unit.getTypeDecls())if(item instanceof ClassTree top){
                    String name=top.getSimpleName().toString();if(!name.isEmpty()){
                        packageTopNames.computeIfAbsent(pkg,k->new HashSet<>()).add(name);
                        String fqd=pkg.isEmpty()?name:pkg+"."+name;if(!topExact.add(fqd))duplicate.add(fqd);
                    }
                }
                new TreeScanner<Void,Void>(){
                    final Deque<String> scopes=new ArrayDeque<>();
                    @Override public Void visitClass(ClassTree c,Void v){
                        String n=c.getSimpleName().toString();if(n.isEmpty())return super.visitClass(c,v);
                        scopes.addLast(n);String q=String.join(".",scopes);exact.add(pkg.isEmpty()?q:pkg+"."+q);
                        try{return super.visitClass(c,v);}finally{scopes.removeLast();}
                    }
                }.scan(unit,null);
            }
            List<Bean> beans=new ArrayList<>();Map<URI,FileState> states=new HashMap<>();
            for(var e:byFile.entrySet())if(!reject.containsKey(e.getKey())){
                FileState state=new FileState(inputs.get(e.getKey()),e.getValue(),positions,request,packageTopNames.getOrDefault(e.getValue().getPackageName()==null?"":e.getValue().getPackageName().toString(),Set.of()),exact,beans,!reject.isEmpty()||byFile.size()!=request.files.size()||!duplicate.isEmpty());states.put(e.getKey(),state);state.beans();
            }
            boolean partial=false;
            for(InputFile f:request.files){
                URI uri=f.toUri();if(reject.containsKey(uri)||!states.containsKey(uri)){
                    String reason=reject.getOrDefault(uri,"missing-parser-unit");output.add(file(f,reason.equals("parse-error")?"parse-error":"partial",List.of(reason),List.of()));partial=true;continue;
                }
                FileState state=states.get(uri);
                try{state.analyze();state.rows.sort(Comparator.comparing((Map<String,Object> x)->(Integer)((Map<?,?>)x.get("start")).get("line"))
                    .thenComparing(x->(Integer)((Map<?,?>)x.get("start")).get("column")).thenComparing(x->(String)x.get("api")));
                    if(!state.reasons.isEmpty())partial=true;output.add(file(f,state.reasons.isEmpty()?"parsed":"partial",state.reasons,state.rows));}
                catch(Fail e){partial=true;output.add(file(f,"partial",List.of(e.reason),List.of()));}
            }
            return m("version",request.canonicalAnchors?2:1,"status",partial?"partial":"parsed","files",output);
        }catch(IOException|RuntimeException e){return m("version",request.canonicalAnchors?2:1,"status","partial","files",request.files.stream().map(f->file(f,"partial",List.of("parser-failure"),List.of())).toList());}
    }
    public static void main(String[] args){
        Request req=null;Map<String,Object> res;
        try{if(args.length!=0)throw new Fail("invalid-request");req=request();res=result(req);String s=json(res);if(s.getBytes(StandardCharsets.UTF_8).length>OUTPUT_MAX)throw new Fail("size-limit");System.out.println(s);return;}
        catch(Fail e){res=m("version",1,"status",e.reason,"files",req==null?List.of():req.files.stream().map(f->file(f,"partial",List.of(e.reason),List.of())).toList());}
        catch(Exception|StackOverflowError e){res=m("version",1,"status","worker-error","files",List.of());}
        System.out.println(json(res));System.exit(2);
    }
}
