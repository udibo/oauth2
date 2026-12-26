package com.udibo.oauth2.docs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.io.StringWriter;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * Compiles every {@code java} code block in {@code java/README.md}, {@code java/docs/} and the
 * shared {@code docs/} against the library, so the guides stay in step with the code.
 *
 * <p>A block is a whole compilation unit: its imports, then at least one top-level type. The test
 * gives each block its own package, so two blocks may declare the same name. Lint warnings fail the
 * block, as they fail the library.
 */
class CodeBlocksTest {
  private static final Pattern FENCE = Pattern.compile("^(\\s*)```(\\S*)\\s*$");
  private static final Pattern TOP_LEVEL_TYPE =
      Pattern.compile(
          "^(public\\s+)?((?:abstract|final|sealed|non-sealed|static)\\s+)*"
              + "(class|interface|enum|record|@interface)\\s+(\\w+)",
          Pattern.MULTILINE);

  /** One fenced block: its file, the line of its opening fence, and its source. */
  record Block(Path file, int line, String source) {
    String name() {
      return repository().relativize(file) + ":" + line;
    }
  }

  @TestFactory
  Stream<DynamicTest> everyJavaBlockCompiles() throws IOException {
    List<Block> blocks = new ArrayList<>();
    for (Path file : documents()) {
      blocks.addAll(blocks(file));
    }
    assertTrue(!blocks.isEmpty(), "found no Java blocks; is udibo.repository.dir right?");
    Path out = Files.createTempDirectory("docs-blocks");
    List<DynamicTest> tests = new ArrayList<>();
    for (int i = 0; i < blocks.size(); i++) {
      Block block = blocks.get(i);
      String pkg = "docs.block" + i;
      tests.add(DynamicTest.dynamicTest(block.name(), () -> compile(block, pkg, out)));
    }
    return tests.stream();
  }

  /** A removed or ignored program must fail its page just as a broken program does. */
  @TestFactory
  Stream<DynamicTest> guideProgramsRun() {
    return Stream.of(
            "java/README.md",
            "java/docs/guides/add-sign-in.md",
            "java/docs/guides/social-sign-in.md",
            "java/docs/guides/host-an-authorization-server.md",
            "java/docs/guides/protect-an-api.md",
            "java/docs/guides/testing.md",
            "java/docs/guides/spring-boot.md",
            "java/docs/guides/jakarta-servlet.md")
        .map(path -> DynamicTest.dynamicTest(path, () -> runProgram(repository().resolve(path))));
  }

  private static void runProgram(Path file) throws Exception {
    List<Block> programs =
        blocks(file).stream()
            .filter(block -> block.source().contains("public static void main("))
            .toList();
    assertEquals(1, programs.size(), "expected one runnable Java program in " + file);
    Path out = Files.createTempDirectory("docs-example");
    String name = compile(programs.getFirst(), "docs.example", out);
    URL classes = out.resolve("classes").toUri().toURL();
    Thread thread = Thread.currentThread();
    ClassLoader parent = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {classes}, parent)) {
      thread.setContextClassLoader(loader);
      loader.loadClass(name).getMethod("main", String[].class).invoke(null, (Object) new String[0]);
    } finally {
      thread.setContextClassLoader(parent);
    }
  }

  /**
   * Javadoc code samples are external snippets ({@code {@snippet class=... region=...}}) whose
   * classes the test compile checks, so an inline Java sample would go unchecked. The CLI's shell
   * transcript is not Java and stays inline.
   */
  @TestFactory
  Stream<DynamicTest> javadocSamplesAreCompiledSnippets() throws IOException {
    Path java = repository().resolve("java");
    List<Path> sources = new ArrayList<>();
    try (Stream<Path> projects = Files.list(java)) {
      for (Path main :
          projects.map(p -> p.resolve("src/main/java")).filter(Files::isDirectory).toList()) {
        try (Stream<Path> walk = Files.walk(main)) {
          walk.filter(p -> p.toString().endsWith(".java")).sorted().forEach(sources::add);
        }
      }
    }
    assertTrue(!sources.isEmpty(), "found no Java sources; is udibo.repository.dir right?");
    List<DynamicTest> tests = new ArrayList<>();
    for (Path source : sources) {
      if (source.endsWith(Path.of("cli/Cli.java"))) {
        continue;
      }
      tests.add(
          DynamicTest.dynamicTest(
              java.relativize(source).toString(),
              () -> {
                String text = Files.readString(source, StandardCharsets.UTF_8);
                if (text.contains("{@snippet :") || text.contains("<pre>{@code")) {
                  fail(
                      source
                          + " has an inline Java sample: move it to the project's"
                          + " src/snippets/java and reference it with {@snippet class=... region=...}");
                }
              }));
    }
    return tests.stream();
  }

  static Path repository() {
    return Path.of(System.getProperty("udibo.repository.dir", "../.."))
        .toAbsolutePath()
        .normalize();
  }

  static List<Path> documents() throws IOException {
    Path root = repository();
    List<Path> files = new ArrayList<>();
    files.add(root.resolve("java/README.md"));
    for (Path dir : List.of(root.resolve("java/docs"), root.resolve("docs"))) {
      try (Stream<Path> walk = Files.walk(dir)) {
        walk.filter(p -> p.toString().endsWith(".md"))
            .filter(p -> !p.startsWith(root.resolve("java/docs/build")))
            .sorted()
            .forEach(files::add);
      }
    }
    return files;
  }

  /** The {@code java} fences of one Markdown file. */
  static List<Block> blocks(Path file) throws IOException {
    List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
    List<Block> found = new ArrayList<>();
    for (int i = 0; i < lines.size(); i++) {
      Matcher open = FENCE.matcher(lines.get(i));
      if (!open.matches() || open.group(2).isEmpty()) {
        continue;
      }
      String indent = open.group(1);
      StringBuilder body = new StringBuilder();
      int start = i + 1;
      int j = start;
      while (j < lines.size() && !lines.get(j).strip().equals("```")) {
        String line = lines.get(j);
        body.append(line.startsWith(indent) ? line.substring(indent.length()) : line).append('\n');
        j++;
      }
      if (open.group(2).toLowerCase(Locale.ROOT).equals("java")) {
        found.add(new Block(file, start, body.toString()));
      }
      i = j;
    }
    return found;
  }

  private static String compile(Block block, String pkg, Path out) throws IOException {
    Matcher type = TOP_LEVEL_TYPE.matcher(block.source());
    if (!type.find()) {
      fail(block.name() + ": a Java block needs a top-level type, not bare statements");
    }
    String firstName = type.group(4);
    String publicName = null;
    type.reset();
    while (type.find()) {
      if (type.group(1) != null) {
        publicName = type.group(4);
        break;
      }
    }
    Path dir = Files.createDirectories(out.resolve("src").resolve(pkg.replace('.', '/')));
    Path source = dir.resolve((publicName == null ? "Block" : publicName) + ".java");
    Files.writeString(source, "package " + pkg + "; " + block.source(), StandardCharsets.UTF_8);

    JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
    StringWriter diagnostics = new StringWriter();
    try (StandardJavaFileManager files = javac.getStandardFileManager(null, null, null)) {
      Iterable<? extends JavaFileObject> units = files.getJavaFileObjects(source);
      List<String> options =
          List.of(
              "--release",
              "21",
              "-proc:none",
              "-Xlint:all",
              "-Werror",
              "-classpath",
              // The compile classpath: JUnit's annotations need apiguardian, a compile-only jar.
              System.getProperty("docs.classpath", System.getProperty("java.class.path")),
              "-d",
              out.resolve("classes").toString());
      Boolean ok = javac.getTask(diagnostics, files, null, options, null, units).call();
      if (!Boolean.TRUE.equals(ok)) {
        fail(
            block.name()
                + " does not compile; a line N below is line "
                + block.line()
                + " + N of the file:\n"
                + diagnostics);
      }
    }
    return pkg + "." + (publicName == null ? firstName : publicName);
  }
}
