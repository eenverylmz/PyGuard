import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class Main {
    private static final String UPLOAD_DIR = "/srv/uploads/";

    public static String readUpload(String fileName) throws IOException {
        Path path = Paths.get(UPLOAD_DIR + fileName);
        return Files.readString(path);
    }

    public static void main(String[] args) throws IOException {
        // fileName comes straight from the request: "../../etc/passwd" escapes UPLOAD_DIR
        String fileName = args[0];
        System.out.println(readUpload(fileName));
    }
}
