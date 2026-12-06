// tests/fixtures/repo_multilang/UserService.java
// Java service with command injection vulnerability

import java.io.*;
import java.util.*;

public class UserService {

    public String getSystemInfo(String input) throws IOException {
        // VULNERABILITY: Command injection via Runtime.exec
        Process process = Runtime.getRuntime().exec("echo " + input);
        BufferedReader reader = new BufferedReader(
            new InputStreamReader(process.getInputStream())
        );
        StringBuilder output = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            output.append(line).append("\n");
        }
        return output.toString();
    }

    public String getSystemInfoSafe(String input) throws IOException {
        // SAFE: Use ProcessBuilder with argument list (no shell interpretation)
        ProcessBuilder pb = new ProcessBuilder("echo", input);
        Process process = pb.start();
        BufferedReader reader = new BufferedReader(
            new InputStreamReader(process.getInputStream())
        );
        StringBuilder output = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            output.append(line).append("\n");
        }
        return output.toString();
    }
}