import com.dex2c.app.dex.DexTables;
import com.dex2c.app.pipeline.CompiledMethod;
import com.dex2c.app.pipeline.DccPipeline;
import com.dex2c.app.pipeline.DccResult;

import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class CodegenCli {
    private static final class Selection {
        final String dexEntry;
        final String className;
        final String methodName;
        final String proto;

        Selection(String dexEntry, String className, String methodName, String proto) {
            this.dexEntry = dexEntry;
            this.className = className;
            this.methodName = methodName;
            this.proto = proto;
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 6) {
            System.err.println("usage: CodegenCli <dexDir> <selections.tsv> <outDir> <targets.json> <dynamicRegister> <stringObfuscation>");
            System.exit(2);
        }
        File dexDir = new File(args[0]);
        File selectionsFile = new File(args[1]);
        File outDir = new File(args[2]);
        File targetsFile = new File(args[3]);
        boolean dynamicRegister = Boolean.parseBoolean(args[4]);
        boolean obfus = Boolean.parseBoolean(args[5]);

        List<Selection> all = new ArrayList<>();
        for (String line : Files.readAllLines(selectionsFile.toPath())) {
            if (line.isBlank()) continue;
            String[] parts = line.split("\t", -1);
            if (parts.length < 4) continue;
            all.add(new Selection(parts[0], parts[1], parts[2], parts[3]));
        }
        if (all.isEmpty()) {
            System.err.println("no selections");
            System.exit(1);
        }

        File[] dexFiles = dexDir.listFiles((dir, name) -> name.endsWith(".dex"));
        if (dexFiles == null || dexFiles.length == 0) {
            System.err.println("no dex files in " + dexDir);
            System.exit(1);
        }
        Arrays.sort(dexFiles, Comparator.comparing(File::getName));

        List<CompiledMethod> compiledAll = new ArrayList<>();
        Map<String, Map<String, Set<String>>> targets = new LinkedHashMap<>();

        for (File dexFile : dexFiles) {
            String entry = dexFile.getName();
            List<Selection> selected = new ArrayList<>();
            for (Selection s : all) {
                if (s.dexEntry.isEmpty() || s.dexEntry.equals(entry)) selected.add(s);
            }
            if (selected.isEmpty()) continue;

            List<String> rules = new ArrayList<>();
            for (Selection s : selected) {
                rules.add("=" + s.className + s.methodName + s.proto);
            }

            DexTables tables = new DexTables(Files.readAllBytes(dexFile.toPath()));
            DccResult result = DccPipeline.INSTANCE.compileDex(
                tables, rules, obfus, dynamicRegister, true, false
            );
            for (String error : result.getErrors()) {
                System.err.println(entry + ": " + error);
            }
            List<CompiledMethod> compiled = result.getCompiled();
            compiledAll.addAll(compiled);

            Map<String, Set<String>> perClass = targets.computeIfAbsent(entry, key -> new LinkedHashMap<>());
            for (CompiledMethod m : compiled) {
                perClass.computeIfAbsent(m.getClassName(), key -> new LinkedHashSet<>())
                    .add(m.getMethodName() + m.getProto());
            }
        }

        if (compiledAll.isEmpty()) {
            System.err.println("no methods compiled");
            System.exit(1);
        }

        outDir.mkdirs();
        DccPipeline.INSTANCE.writeCompiledMethods(outDir.getAbsolutePath(), compiledAll);
        if (dynamicRegister) {
            DccPipeline.INSTANCE.writeDynamicRegister(outDir.getAbsolutePath(), compiledAll, obfus);
        } else {
            DccPipeline.INSTANCE.writeDummyDynamicRegister(outDir.getAbsolutePath());
        }

        targetsFile.getParentFile().mkdirs();
        Files.writeString(targetsFile.toPath(), targetsJson(targets));
    }

    private static String targetsJson(Map<String, Map<String, Set<String>>> targets) {
        StringBuilder sb = new StringBuilder();
        sb.append('{');
        boolean firstDex = true;
        for (Map.Entry<String, Map<String, Set<String>>> dex : targets.entrySet()) {
            if (!firstDex) sb.append(',');
            firstDex = false;
            sb.append(q(dex.getKey())).append(":{");
            boolean firstClass = true;
            for (Map.Entry<String, Set<String>> cls : dex.getValue().entrySet()) {
                if (!firstClass) sb.append(',');
                firstClass = false;
                sb.append(q(cls.getKey())).append(":[");
                boolean firstMethod = true;
                for (String method : cls.getValue()) {
                    if (!firstMethod) sb.append(',');
                    firstMethod = false;
                    sb.append(q(method));
                }
                sb.append(']');
            }
            sb.append('}');
        }
        sb.append('}');
        return sb.toString();
    }

    private static String q(String value) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        return sb.append('"').toString();
    }
}
