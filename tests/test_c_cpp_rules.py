"""
C/C++ test fixtures for PyGuard rules.

Each function returns (name, source_code, expected_rule_ids).
"""

# ── C Test Cases ───────────────────────────────────────────────────────────────

def get_c_buffer_overflow_tests():
    return [
        ("strcpy_unsafe", r"""
#include <string.h>
void foo(char *input) {
    char buf[64];
    strcpy(buf, input);
}
""", ["PYG100"]),
        ("gets_unsafe", r"""
#include <stdio.h>
void foo(void) {
    char buf[256];
    gets(buf);
}
""", ["PYG100"]),
        ("sprintf_unsafe", r"""
#include <stdio.h>
void foo(char *input) {
    char buf[128];
    sprintf(buf, input);
}
""", ["PYG100"]),
        ("safe_strncpy", r"""
#include <string.h>
void foo(char *input) {
    char buf[64];
    strncpy(buf, input, sizeof(buf) - 1);
}
""", []),  # Should NOT flag — strncpy is safer
        ("scanf_unbounded", r"""
#include <stdio.h>
void foo(void) {
    char buf[256];
    scanf("%s", buf);
}
""", ["PYG100"]),
    ]


def get_c_command_injection_tests():
    return [
        ("system_call", r"""
#include <stdlib.h>
void run(char *cmd) {
    system(cmd);
}
""", ["PYG101"]),
        ("popen_call", r"""
#include <stdio.h>
void run(char *cmd) {
    FILE *f = popen(cmd, "r");
}
""", ["PYG101"]),
        ("execvp_call", r"""
#include <unistd.h>
void run(char *path, char **argv) {
    execvp(path, argv);
}
""", ["PYG101"]),
        ("safe_system_literal", r"""
#include <stdlib.h>
void run(void) {
    system("echo hello");
}
""", ["PYG101"]),  # Still flagged — system() is always dangerous
    ]


def get_c_format_string_tests():
    return [
        ("printf_user_input", r"""
#include <stdio.h>
void log_msg(char *fmt) {
    printf(fmt);
}
""", ["PYG102"]),
        ("sprintf_dynamic", r"""
#include <stdio.h>
void format(char *dst, char *fmt) {
    sprintf(dst, fmt);
}
""", ["PYG102"]),
        ("safe_printf", r"""
#include <stdio.h>
void log_msg(char *msg) {
    printf("%s", msg);
}
""", []),  # Should NOT flag — literal format string
    ]


def get_c_insecure_crypto_tests():
    return [
        ("rand_usage", r"""
#include <stdlib.h>
int get_token(void) {
    return rand();
}
""", ["PYG103"]),
        ("md5_openssl", r"""
#include <openssl/evp.h>
void hash(void) {
    EVP_md5();
}
""", ["PYG103"]),
        ("des_usage", r"""
#include <openssl/des.h>
void encrypt(void) {
    DES_set_key(NULL, NULL);
}
""", ["PYG103"]),
    ]


def get_c_integer_overflow_tests():
    return [
        ("malloc_mult", r"""
#include <stdlib.h>
void *alloc(unsigned long n) {
    return malloc(n * sizeof(int));
}
""", ["PYG104"]),
        ("calloc_overflow", r"""
#include <stdlib.h>
void *alloc(size_t a, size_t b) {
    return calloc(a, b);
}
""", ["PYG104"]),
        ("safe_malloc", r"""
#include <stdlib.h>
void *alloc(size_t n) {
    return malloc(n);
}
""", []),
    ]


def get_c_hardcoded_keys_tests():
    return [
        ("hardcoded_key", r"""
static const char key[] = "my-secret-key-12345";
static const unsigned char iv[] = {0x01, 0x02, 0x03, 0x04};
""", ["PYG105"]),
        ("hardcoded_password", r"""
char password[] = "admin123";
""", ["PYG105"]),
        ("safe_const", r"""
const char *msg = "Hello, world!";
""", []),
    ]


def get_c_path_traversal_tests():
    return [
        ("fopen_dynamic", r"""
#include <stdio.h>
void open_file(char *path) {
    FILE *f = fopen(path, "r");
}
""", ["PYG113"]),
        ("open_dynamic", r"""
#include <fcntl.h>
void open_file(char *path) {
    int fd = open(path, O_RDONLY);
}
""", ["PYG113"]),
        ("safe_fopen", r"""
#include <stdio.h>
void open_file(void) {
    FILE *f = fopen("/etc/hosts", "r");
}
""", []),
    ]


# ── C++ Test Cases ─────────────────────────────────────────────────────────────

def get_cpp_unsafe_cast_tests():
    return [
        ("c_style_cast", r"""
void foo(int *p) {
    char *c = (char *)p;
}
""", ["PYG110"]),
        ("reinterpret_cast", r"""
void foo(int *p) {
    char *c = reinterpret_cast<char *>(p);
}
""", ["PYG110"]),
        ("safe_static_cast", r"""
void foo(double d) {
    int i = static_cast<int>(d);
}
""", []),
    ]


def get_cpp_use_after_free_tests():
    return [
        ("use_after_delete", r"""
void foo() {
    char *buf = new char[256];
    delete[] buf;
    buf[0] = 'A';
}
""", ["PYG111"]),
        ("use_after_free", r"""
#include <stdlib.h>
void foo() {
    char *buf = (char *)malloc(256);
    free(buf);
    buf[0] = 'X';
}
""", ["PYG111"]),
    ]


def get_cpp_insecure_random_tests():
    return [
        ("cpp_rand", r"""
#include <cstdlib>
int token() {
    return std::rand();
}
""", ["PYG112"]),
        ("cpp_srand", r"""
#include <cstdlib>
void seed() {
    std::srand(42);
}
""", ["PYG112"]),
    ]


def get_cpp_path_traversal_tests():
    return [
        ("ifstream_dynamic", r"""
#include <fstream>
void read(char *path) {
    std::ifstream f(path);
}
""", ["PYG113"]),
    ]


# ── Aggregate runner ──────────────────────────────────────────────────────────

def get_all_tests():
    """Return all C/C++ test cases as (name, source, expected_ids, language)."""
    tests = []
    for name, source, ids in get_c_buffer_overflow_tests():
        tests.append((name, source, ids, "c"))
    for name, source, ids in get_c_command_injection_tests():
        tests.append((name, source, ids, "c"))
    for name, source, ids in get_c_format_string_tests():
        tests.append((name, source, ids, "c"))
    for name, source, ids in get_c_insecure_crypto_tests():
        tests.append((name, source, ids, "c"))
    for name, source, ids in get_c_integer_overflow_tests():
        tests.append((name, source, ids, "c"))
    for name, source, ids in get_c_hardcoded_keys_tests():
        tests.append((name, source, ids, "c"))
    for name, source, ids in get_c_path_traversal_tests():
        tests.append((name, source, ids, "c"))
    for name, source, ids in get_cpp_unsafe_cast_tests():
        tests.append((name, source, ids, "cpp"))
    for name, source, ids in get_cpp_use_after_free_tests():
        tests.append((name, source, ids, "cpp"))
    for name, source, ids in get_cpp_insecure_random_tests():
        tests.append((name, source, ids, "cpp"))
    for name, source, ids in get_cpp_path_traversal_tests():
        tests.append((name, source, ids, "cpp"))
    for name, source, ids in get_csharp_sql_injection_tests():
        tests.append((name, source, ids, "csharp"))
    for name, source, ids in get_csharp_xss_tests():
        tests.append((name, source, ids, "csharp"))
    for name, source, ids in get_csharp_deserialization_tests():
        tests.append((name, source, ids, "csharp"))
    for name, source, ids in get_csharp_path_traversal_tests():
        tests.append((name, source, ids, "csharp"))
    for name, source, ids in get_csharp_xxe_tests():
        tests.append((name, source, ids, "csharp"))
    for name, source, ids in get_csharp_command_injection_tests():
        tests.append((name, source, ids, "csharp"))
    for name, source, ids in get_csharp_hardcoded_secrets_tests():
        tests.append((name, source, ids, "csharp"))
    return tests


# ── C# Test Cases ──────────────────────────────────────────────────────────────

def get_csharp_sql_injection_tests():
    return [
        ("sql_concat", """
void Query(string userInput) {
    string sql = "SELECT * FROM users WHERE id = " + userInput;
    cmd.ExecuteScalar();
}
""", ["PYG120"]),
        ("sql_interpolation", """
void Query(string userInput) {
    string sql = $"SELECT * FROM users WHERE id = {userInput}";
    cmd.ExecuteScalar();
}
""", ["PYG120"]),
        ("safe_parameterized", """
void Query(string userInput) {
    cmd.CommandText = "SELECT * FROM users WHERE id = @id";
    cmd.Parameters.AddWithValue("@id", userInput);
    cmd.ExecuteScalar();
}
""", []),
    ]


def get_csharp_xss_tests():
    return [
        ("xss_response_write", """
void Render(string userInput) {
    Response.Write(userInput);
}
""", ["PYG121"]),
        ("xss_html_raw", """
void Render(string userInput) {
    Html(userInput);
}
""", []),  # Html() alone is not Html.Raw — skip
        ("safe_html_encode", """
void Render(string userInput) {
    Response.Write(HttpUtility.HtmlEncode(userInput));
}
""", []),
    ]


def get_csharp_deserialization_tests():
    return [
        ("binary_formatter_new", """
void LoadData(byte[] data) {
    var bf = new BinaryFormatter();
}
""", ["PYG122"]),
        ("binary_formatter_deserialize", """
void LoadData(byte[] data) {
    var bf = new BinaryFormatter();
    bf.Deserialize(new MemoryStream(data));
}
""", ["PYG122"]),
        ("safe_json_deserialize", """
void LoadData(string json) {
    var obj = System.Text.Json.JsonSerializer.Deserialize<MyType>(json);
}
""", []),
    ]


def get_csharp_path_traversal_tests():
    return [
        ("file_read_all_text_dynamic", """
void ReadFile(string path) {
    string content = File.ReadAllText(path);
}
""", ["PYG123"]),
        ("filestream_dynamic", """
void ReadFile(string path) {
    var fs = new FileStream(path, FileMode.Open);
}
""", ["PYG123"]),
        ("safe_file_read", """
void ReadFile() {
    string content = File.ReadAllText("/etc/hosts");
}
""", []),
    ]


def get_csharp_xxe_tests():
    return [
        ("xml_text_reader_new", """
void ParseXml(string xml) {
    var reader = new XmlTextReader(xml);
}
""", ["PYG124"]),
        ("xml_document_load_dynamic", """
void ParseXml(string xml) {
    var doc = new XmlDocument();
    doc.LoadXml(xml);
}
""", ["PYG124"]),
        ("safe_xml_reader", """
void ParseXml(string xml) {
    var settings = new XmlReaderSettings();
    settings.DtdProcessing = DtdProcessing.Prohibit;
    var reader = XmlReader.Create(new StringReader(xml), settings);
    var doc = new XmlDocument();
    doc.Load(reader);
}
""", []),
    ]


def get_csharp_command_injection_tests():
    return [
        ("process_start_dynamic", """
void RunCmd(string cmd) {
    Process.Start("cmd.exe", cmd);
}
""", ["PYG125"]),
        ("process_start_info_dynamic", """
void RunCmd(string fileName) {
    var psi = new ProcessStartInfo();
    psi.FileName = fileName;
    Process.Start(psi);
}
""", ["PYG125"]),
        ("safe_process_start", """
void RunCmd() {
    Process.Start("notepad.exe", "readme.txt");
}
""", []),
    ]


def get_csharp_hardcoded_secrets_tests():
    return [
        ("hardcoded_password_field", """
class Config {
    private string password = "S3cretP@ss!";
    private string apiKey = "sk_test_4eC39HqLyjWDarjtT1zdp7dc";
}
""", ["PYG126"]),
        ("hardcoded_connection_string", """
class Config {
    private string connectionString = "Server=db.example.com;User Id=admin;Password=hunter2;";
}
""", ["PYG126"]),
        ("safe_env_var", """
class Config {
    private string password = Environment.GetEnvironmentVariable("DB_PASSWORD");
}
""", []),
    ]


# ── Tests ──────────────────────────────────────────────────────────────────────

import pytest

from core.analyzer import analyze_source

_EXT = {"c": "c", "cpp": "cpp", "csharp": "cs"}


@pytest.mark.parametrize("name,source,expected,language", get_all_tests(), ids=lambda v: v if isinstance(v, str) and "\n" not in v else "")
def test_fixture(name, source, expected, language):
    got = {f.rule_id for f in analyze_source(source, f"x.{_EXT[language]}", language)}
    if expected:
        assert set(expected) <= got
    else:
        assert got == set()
