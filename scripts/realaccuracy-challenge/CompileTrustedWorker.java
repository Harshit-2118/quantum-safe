// Compile scanner-owned JavaSourceInventory.java only; never compile target fixtures.
// This helper is used by the challenge transport to avoid repeated JEP 330 compilation.
import javax.tools.ToolProvider;
import java.nio.file.*;
public class CompileTrustedWorker {
    public static void main(String[] args) throws Exception {
        if (args.length != 3) throw new IllegalArgumentException("expected worker, classdir, emptyclasspath");
        Path worker = Path.of(args[0]).toAbsolutePath().normalize();
        Path out = Path.of(args[1]).toAbsolutePath().normalize();
        Path empty = Path.of(args[2]).toAbsolutePath().normalize();
        if (!"JavaSourceInventory.java".equals(worker.getFileName().toString())
            || !Files.isRegularFile(worker)
            || !Files.isDirectory(out)
            || !Files.isDirectory(empty)) throw new IllegalArgumentException("wrong worker input");
        var compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) System.exit(3);
        int code = compiler.run(null, null, null,
                "-encoding", "UTF-8", "-proc:none", "-implicit:none",
                "-classpath", empty.toString(), "-d", out.toString(), worker.toString());
        if (code != 0) System.exit(code);
    }
}
