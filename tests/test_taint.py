import pytest

from razorwire.analyzers.csharp_rules import CSharpAnalyzer
from razorwire.model import ProjectContext

CTRL = "public class HomeController : Controller {{\n{body}\n}}"


def c(body: str) -> str:
    return CTRL.format(body=body)


@pytest.mark.parametrize(
    "body,rule",
    [
        (
            'public IActionResult A(string n) { var s = "SELECT * FROM t WHERE n=\'" + n + "\'"; new SqlCommand(s, c); return Ok(); }',
            "RW101",
        ),
        (
            'public IActionResult A(string n) { var cmd = conn.CreateCommand(); cmd.CommandText = $"DELETE FROM t WHERE n = {n}"; return Ok(); }',
            "RW101",
        ),
        ('public IActionResult A(string n) { db.Users.FromSqlRaw("SELECT * FROM U WHERE N = \'" + n + "\'"); return Ok(); }', "RW101"),
        ('public IActionResult A(string n) { conn.Query<User>("SELECT * FROM U WHERE N = \'" + n + "\'"); return Ok(); }', "RW101"),
        ('public IActionResult A(string h) { Process.Start("ping", h); return Ok(); }', "RW103"),
        ('public IActionResult A(string u) { new DirectorySearcher($"(uid={u})"); return Ok(); }', "RW104"),
        ('public IActionResult A(string f) { return File(System.IO.File.ReadAllBytes("/d/" + f), "x"); }', "RW120"),
        ("public IActionResult A(string u) { new WebClient().DownloadString(u); return Ok(); }", "RW130"),
        ("public IActionResult A(string u) { return Redirect(u); }", "RW131"),
        ('public IActionResult A() { var q = Request.Query["q"]; Response.Headers["X"] = q; return Ok(); }', "RW110"),
        ("public IActionResult A(string p) { new Regex(p); return Ok(); }", "RW108"),
        ('public IActionResult A(string m) { _logger.LogInformation("user " + m); return Ok(); }', "RW109"),
        ("public IActionResult A(string t) { Type.GetType(t); return Ok(); }", "RW107"),
    ],
)
def test_tainted_flow_reaches_sink(analyze, body, rule):
    assert rule in analyze(c(body))


@pytest.mark.parametrize(
    "body",
    [
        'public IActionResult A(int id) { var s = "SELECT * FROM t WHERE id=" + id; return View(db.T.FromSqlRaw(s)); }',
        'public IActionResult A(string n) { var cmd = new SqlCommand("SELECT * FROM t WHERE n=@n", c); cmd.Parameters.AddWithValue("@n", n); return Ok(); }',
        'public IActionResult A(string n) { return View(db.U.FromSqlInterpolated($"SELECT * FROM U WHERE N = {n}")); }',
        'public IActionResult A(string n) { return View(db.U.FromSql($"SELECT * FROM U WHERE N = {n}")); }',
        'public IActionResult A(string f) { var n = Path.GetFileName(f); return PhysicalFile(Path.Combine("/d", n), "x"); }',
        "public IActionResult A(string u) { if (Url.IsLocalUrl(u)) return Redirect(u); return Ok(); }",
        'public IActionResult A(string u) { return Redirect(Url.Content("~/") + "#q=" + Uri.EscapeDataString(u)); }',
        'public IActionResult A(string id) { var n = int.Parse(id); new SqlCommand("SELECT * FROM t WHERE id=" + n, c); return Ok(); }',
        "public IActionResult A(string p) { new Regex(Regex.Escape(p), RegexOptions.None, TimeSpan.FromSeconds(1)); return Ok(); }",
        'private void Helper(string s) { Process.Start("ping", s); }',
    ],
)
def test_sanitised_or_safe_flows_stay_quiet(analyze, body):
    found = analyze(c(body)) & {"RW101", "RW102", "RW103", "RW108", "RW120", "RW131"}
    assert found == set()


def test_sanitiser_is_category_specific(analyze):
    # GetFileName makes a path safe but not SQL
    body = 'public IActionResult A(string f) { var n = Path.GetFileName(f); new SqlCommand("SELECT * FROM t WHERE n=\'" + n + "\'", c); return Ok(); }'
    assert "RW101" in analyze(c(body))


def test_taint_through_string_builder(analyze):
    body = 'public IActionResult A(string n) { var sb = new StringBuilder("SELECT * FROM t WHERE n=\'"); sb.Append(n); new SqlCommand(sb.ToString(), c); return Ok(); }'
    assert "RW101" in analyze(c(body))


def test_console_and_main_args_are_sources(analyze):
    code = 'class P { static void Main(string[] args) { Process.Start("cmd.exe", "/c ping " + args[0]); var n = System.Console.ReadLine(); new SqlCommand("SELECT * FROM t WHERE n=\'" + n + "\'", c); } }'
    assert {"RW103", "RW101"} <= analyze(code, "Program.cs")


def test_razor_page_bind_property_is_source(analyze):
    code = 'public class IndexModel : PageModel { [BindProperty] public string Q { get; set; } public void OnPost() { Process.Start("x", Q); } }'
    assert "RW103" in analyze(code, "Pages/Index.cshtml.cs")


def test_asmx_only_webmethods_are_entrypoints(analyze):
    code = 'public class Svc : System.Web.Services.WebService { public void Helper(string s) { Process.Start("x", s); } [WebMethod] public void Run(string s) { Process.Start("y", s); } }'
    rules = [f for f in CSharpAnalyzer(ProjectContext(".")).analyze("Svc.asmx.cs", code, []) if f.rule_id == "RW103"]
    assert len(rules) == 1


def test_webforms_textbox_is_source(analyze):
    code = 'public partial class Default : System.Web.UI.Page { protected void Go(object s, EventArgs e) { new SqlCommand("SELECT * FROM t WHERE n=\'" + txtName.Text + "\'", c); } }'
    assert "RW101" in analyze(code, "Default.aspx.cs")


def test_dynamic_sql_without_proven_source_is_rw102(analyze):
    code = 'class R { string Q(string where) { return "SELECT * FROM t WHERE " + where; } void Run(string w) { var s = "SELECT * FROM t WHERE " + w; new SqlCommand(s, c); } }'
    assert "RW102" in analyze(code, "Data/R.cs")


def test_minimal_api_handlers_are_entrypoints(analyze):
    code = """public static class Endpoints {
        public static void Register(WebApplication app) { app.MapPost("/bad", (Delegate)Bad); }
        public static IResult Bad([FromBody] LoginRequest model, [FromServices] Database db) {
            var c = new SqliteCommand($"SELECT * FROM users WHERE name = '{model.Name}'", db.Db); return Results.Ok(); }
        public static IResult Helper(string s) { Process.Start("x", s); return Results.Ok(); } }"""
    rules = analyze(code, "Endpoints.cs")
    assert "RW101" in rules and "RW103" not in rules


def test_minimal_api_lambda_handlers(analyze):
    code = 'var app = builder.Build(); app.MapGet("/run", (string cmd, AppDb db) => { Process.Start("sh", cmd); return Results.Ok(); }); app.MapGet("/ok", (int id, AppDb db) => db.Find(id));'
    assert "RW103" in analyze(code, "Program.cs")
