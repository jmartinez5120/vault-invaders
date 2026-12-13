"""Notes editor: paste in (Ctrl+V, bracketed terminal paste, typed UTF-8) and copy out (Ctrl+C)."""
import vault_invaders as vi


class FakeScr:
    """Feeds queued keys to getch(); -1 when empty. Honours curses.ungetch via a pushback list."""
    def __init__(self, keys):
        self.keys = list(keys)

    def getch(self):
        return self.keys.pop(0) if self.keys else -1

    def timeout(self, ms):
        pass


def make_app(monkeypatch, keys=(), text=""):
    app = vi.VaultApp.__new__(vi.VaultApp)
    app.scr = FakeScr(keys)
    monkeypatch.setattr(vi.curses, "ungetch", lambda c: app.scr.keys.insert(0, c))
    app.toasts = []
    app.toast = lambda msg, *a, **k: app.toasts.append(msg)
    app.form = {"notes": text}
    app.mode = "form"
    app._open_notes_editor()
    return app


def text_of(app):
    return "\n".join(app.notes_lines)


def test_sanitize_paste_normalises_newlines_tabs_and_controls():
    assert vi.sanitize_paste("a\r\nb\rc\td\x07e\x1bf\x9bg") == "a\nb\nc    defg"
    assert vi.sanitize_paste("ünïcødé ✓") == "ünïcødé ✓"


def test_insert_text_single_and_multi_line():
    lines = ["hello world"]
    assert vi.insert_text(lines, 0, 5, ",") == (0, 6)
    assert lines == ["hello, world"]
    lines = ["AB"]
    assert vi.insert_text(lines, 0, 1, "1\n2\n3") == (2, 1)
    assert lines == ["A1", "2", "3B"]


def test_ctrl_v_pastes_multiline_clipboard_at_cursor(monkeypatch):
    app = make_app(monkeypatch, text="start end")
    app.notes_cx = 6
    monkeypatch.setattr(vi, "read_from_clipboard", lambda: "line1\r\nline2 ✓\n")
    app.handle_notes_editor_input(22)
    assert text_of(app) == "start line1\nline2 ✓\nend"
    assert (app.notes_cy, app.notes_cx) == (2, 0)
    assert app.mode == "notes_editor"


def test_ctrl_v_empty_clipboard_toasts(monkeypatch):
    app = make_app(monkeypatch)
    monkeypatch.setattr(vi, "read_from_clipboard", lambda: "")
    app.handle_notes_editor_input(22)
    assert app.toasts == ["CLIPBOARD EMPTY"] and text_of(app) == ""


def test_bracketed_paste_is_inserted_not_saved(monkeypatch):
    payload = "user: bob\npass: s3cret ✓\n".encode()
    keys = list(b"[200~") + list(payload) + list(b"\x1b[201~")
    app = make_app(monkeypatch, keys=keys)
    app.handle_notes_editor_input(27)
    assert app.mode == "notes_editor"           # ESC of the paste did NOT save/close
    assert text_of(app) == "user: bob\npass: s3cret ✓\n"


def test_plain_esc_still_saves(monkeypatch):
    app = make_app(monkeypatch, text="keep me")
    app.handle_notes_editor_input(27)
    assert app.mode == "form" and app.form["notes"] == "keep me"


def test_esc_with_other_keys_pushes_them_back(monkeypatch):
    app = make_app(monkeypatch, keys=[ord("["), ord("A")])
    app.handle_notes_editor_input(27)
    assert app.mode == "form"
    assert app.scr.keys == [ord("["), ord("A")]  # not swallowed


def test_typed_utf8_character(monkeypatch):
    b = "é".encode()
    app = make_app(monkeypatch, keys=list(b[1:]))
    app.handle_notes_editor_input(b[0])
    assert text_of(app) == "é" and app.notes_cx == 1


def test_enter_in_raw_mode_splits_line(monkeypatch):
    app = make_app(monkeypatch, text="ab")
    app.notes_cx = 1
    app.handle_notes_editor_input(13)
    assert app.notes_lines == ["a", "b"]


def test_ctrl_c_copies_all_notes(monkeypatch):
    app = make_app(monkeypatch, text="one\ntwo")
    copied = []
    monkeypatch.setattr(vi, "copy_to_clipboard", lambda t: copied.append(t) or True)
    app.handle_notes_editor_input(3)
    assert copied == ["one\ntwo"] and app.toasts == ["NOTES COPIED"]
    assert app.mode == "notes_editor"
