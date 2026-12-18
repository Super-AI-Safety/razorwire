from razorwire.lexer import lex, matching, split_args


def test_comments_and_strings_are_masked():
    src = lex('var a = "DROP // not a comment"; // Process.Start(x)\n/* Html.Raw */ b();')
    assert "Process.Start" not in src.masked
    assert "Html.Raw" not in src.masked
    assert "DROP" not in src.masked
    assert len(src.masked) == len(src.text)
    assert src.strings_in(0, len(src.text))[0].value == "DROP // not a comment"


def test_interpolation_holes_stay_visible():
    src = lex('var q = $"SELECT * FROM t WHERE id = {userId} AND x = {{literal}}";')
    assert "userId" in src.masked
    assert "literal" not in src.masked
    lit = src.strings_in(0, len(src.text))[0]
    assert lit.interpolated


def test_verbatim_and_raw_strings():
    src = lex('var p = @"C:\\dir\\""quoted"""; var r = """raw "text" here"""; f();')
    assert "quoted" not in src.masked and "raw" not in src.masked
    assert "f()" in src.masked


def test_char_literals_do_not_open_strings():
    src = lex("var c = '\"'; Process.Start(x);")
    assert "Process.Start" in src.masked


def test_matching_and_split_args():
    text = 'f(a, g(b, c), new[] { 1, 2 }, "x,y")'
    src = lex(text)
    close = matching(src.masked, 1)
    assert close == len(text) - 1
    spans = split_args(src.masked, 2, close)
    assert len(spans) == 4


def test_line_and_column():
    src = lex("a();\n  b();\n")
    off = src.text.index("b")
    assert src.line_of(off) == 2 and src.col_of(off) == 3
