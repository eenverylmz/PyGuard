package samples;

public class java_injection_test {
  public static void main(String[] args) throws Exception {
    String cmd = args[0];
    Runtime.getRuntime().exec(cmd); // should trigger injection pattern
  }
}