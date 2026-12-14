package org.elasticsearch.xpack.esql.parser;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.antlr.v4.runtime.*;

// Minimal environment for the two upstream ANTLR base classes.
final class EsqlConfig {
    boolean isDevVersion() { return false; }
}
final class ParsingException extends RuntimeException {
    ParsingException(String message, Object... args) { super(message); }
}

public final class Check {
    static List<String> diagnostics(String text) {
        List<String> errors = new ArrayList<>();
        var collector = new BaseErrorListener() {
            @Override
            public void syntaxError(Recognizer<?,?> recognizer, Object symbol, int line,
                                    int column, String message, RecognitionException e) {
                errors.add("line " + line + ", col " + (column + 1) + " " + message);
            }
        };
        var settings = new EsqlConfig();
        var lexer = new EsqlBaseLexer(CharStreams.fromString(text));
        lexer.setEsqlConfig(settings);
        lexer.removeErrorListeners();
        lexer.addErrorListener(collector);
        var parser = new EsqlBaseParser(new CommonTokenStream(lexer));
        parser.setEsqlConfig(settings);
        parser.removeErrorListeners();
        parser.addErrorListener(collector);
        parser.statements();  // the top-level production includes EOF
        return errors;
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0) throw new IllegalArgumentException("Expected ES|QL files");
        if (diagnostics("FROM demo-* | WHERE event.code ==").isEmpty())
            throw new IllegalStateException("Invalid control accepted");
        System.out.println("PASS malformed WHERE rejected");
        int failures = 0;
        for (String file : args) {
            var path = Path.of(file);
            var errors = diagnostics(Files.readString(path));
            if (!errors.isEmpty()) failures++;
            System.out.println((errors.isEmpty() ? "PASS " : "FAIL ") + path.getParent().getFileName()
                + " " + path.getFileName() + (errors.isEmpty() ? "" : " " + errors));
        }
        if (failures != 0) throw new IllegalStateException(failures + " files failed");
    }
}
