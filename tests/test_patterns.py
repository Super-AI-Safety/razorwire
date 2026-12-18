import pytest


@pytest.mark.parametrize(
    "code,rule",
    [
        ("var f = new BinaryFormatter(); f.Deserialize(s);", "RW301"),
        ("var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };", "RW302"),
        ("var r = new JavaScriptSerializer(new SimpleTypeResolver());", "RW303"),
        ("var md5 = MD5.Create();", "RW401"),
        ("var d = new DESCryptoServiceProvider();", "RW402"),
        ("aes.Mode = CipherMode.ECB;", "RW403"),
        ("rsa.Encrypt(data, RSAEncryptionPadding.Pkcs1);", "RW404"),
        ("var rsa = new RSACryptoServiceProvider(1024);", "RW405"),
        ("var k = new Rfc2898DeriveBytes(pwd, salt, 1000);", "RW406"),
        ("var r = new Random(); var token = r.Next().ToString();", "RW407"),
        ("ServicePointManager.ServerCertificateValidationCallback = (a, b, c, d) => true;", "RW420"),
        ("handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;", "RW420"),
        ("ServicePointManager.SecurityProtocol = SecurityProtocolType.Ssl3;", "RW421"),
        ("p.ValidateLifetime = false;", "RW502"),
        ("p.ValidateIssuer = false;", "RW503"),
        ("var o = new CookieOptions { HttpOnly = false };", "RW504"),
        ("policy.AllowAnyOrigin().AllowCredentials();", "RW514"),
        ('var re = new Regex("^(a+)+$");', "RW108"),
        ("var x = new XmlTextReader(s) { DtdProcessing = DtdProcessing.Parse };", "RW310"),
        ("var o = new IdentityOptions(); o.Lockout.AllowedForNewUsers = false;", "RW508"),
    ],
)
def test_pattern_rules(analyze, code, rule):
    assert rule in analyze("class T { void M() { " + code + " } }", "Lib/T.cs")


def test_safe_crypto_is_quiet(analyze):
    code = "class T { void M() { var s = SHA256.Create(); var k = new Rfc2898DeriveBytes(p, salt, 600000, HashAlgorithmName.SHA256); var b = RandomNumberGenerator.GetBytes(32); } }"
    assert analyze(code, "Lib/T.cs") & {"RW401", "RW406", "RW407"} == set()


def test_legacy_xmldocument_only_on_old_frameworks(analyze):
    code = "class T { void M() { var d = new XmlDocument(); d.LoadXml(x); } }"
    assert "RW311" in analyze(code, "T.cs", ["net451"])
    assert "RW311" not in analyze(code, "T.cs", ["net48"])


def test_empty_catch_only_for_generic_exception(analyze):
    assert "RW801" in analyze("class T { void M() { try { a(); } catch (Exception) { } } }", "T.cs")
    assert "RW801" in analyze("class T { void M() { try { a(); } catch { } } }", "T.cs")
    assert "RW801" not in analyze("class T { void M() { try { a(); } catch (OperationCanceledException) { } } }", "T.cs")


def test_controller_csrf_and_authorization(analyze):
    code = "public class AdminController : Controller { [HttpPost] public IActionResult DeleteUser(int id) => Ok(); }"
    assert {"RW510", "RW512"} <= analyze(code)
    safe = "[Authorize] [AutoValidateAntiforgeryToken] public class AdminController : Controller { [HttpPost] public IActionResult DeleteUser(int id) => Ok(); }"
    assert analyze(safe) & {"RW510", "RW512"} == set()
    api = "[ApiController] [Authorize] public class ItemsController : ControllerBase { [HttpPost] public IActionResult Create(Item i) => Ok(); }"
    assert "RW510" not in analyze(api)
