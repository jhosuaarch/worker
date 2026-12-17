import brut.directory.ExtFile;
import brut.androlib.src.SmaliBuilder;
import brut.androlib.src.SmaliDecoder;
import java.io.File;

public class SmaliTool {
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: SmaliTool baksmali <dex> <outDir> | assemble <appDir> <outDex>");
            System.exit(2);
        }
        if (args[0].equals("baksmali")) {
            SmaliDecoder.decode(new File(args[1]), new File(args[2]), null, false, 26);
        } else if (args[0].equals("assemble")) {
            SmaliBuilder.build(new ExtFile(args[1]), new File(args[2]), 26);
        } else {
            System.err.println("unknown cmd");
            System.exit(2);
        }
    }
}
