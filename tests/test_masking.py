import pytest
from ttylib import keys, masking


def visible(data: bytes, shown=()):
    lines = keys.typed_lines(data)
    hidden = masking.hidden_inputs(lines, shown)
    return [masking.MASK if i in hidden else line.text for i, line in enumerate(lines)]


@pytest.mark.parametrize(
    "command",
    ["sudo ls", "su -", "ssh mira@host", "mysql -u root -p", "x | sudo tee y"],
)
@pytest.mark.parametrize(
    "password", ["hunter", "Harbour-Lamp-42", "correct horse battery", "1234", "a/b/c"]
)
def test_answer_to_a_password_prompt_is_hidden(command, password):
    data = f"{command}\r{password}\rid\r".encode()
    assert visible(data) == [command, masking.MASK, "id"]


def test_passwd_asks_three_times():
    assert visible(b"passwd\rone\rtwo\rtwo\rls\r") == ["passwd"] + [
        masking.MASK
    ] * 3 + ["ls"]


def test_command_after_a_cached_sudo_stays_visible():
    assert visible(b"sudo ls\rwhoami\rcat /etc/passwd\r") == [
        "sudo ls", "whoami", "cat /etc/passwd",
    ]  # fmt: skip


def test_prompt_on_the_screen_hides_even_a_command_name():
    shown = ["$ ./unlock", "Vault passphrase: ", "ok", "$ id"]
    assert visible(b"./unlock\rcat dog\rid\r", shown) == [
        "./unlock",
        masking.MASK,
        "id",
    ]


def test_word_that_was_echoed_behind_a_prompt_is_not_hidden():
    shown = ["$ sudo ls", "$ mytool"]
    assert visible(b"sudo ls\rmytool\r", shown) == ["sudo ls", "mytool"]


def test_password_typed_at_the_wrong_moment():
    assert visible(b"Quiet-Otter-77\r") == [masking.MASK]


def test_tail_of_a_cut_password():
    lines = keys.typed_lines(b"tter-77\rid\r", start_lost=True)
    assert masking.hidden_inputs(lines) == {0}


def test_hidden_input_is_masked_on_the_screen_as_well():
    lines = keys.typed_lines(b"Quiet-Otter-77\r")
    secrets = masking.secrets_in(lines, masking.hidden_inputs(lines))
    text = masking.mask_text("$ Quiet-Otter-77: command not found", secrets)
    assert text == "$ [masked]: command not found"


@pytest.mark.parametrize(
    "text, expected",
    [
        ("export AWS=AKIA" + "ABCDEFGHIJKLMNOP", "export AWS=[masked]"),
        ("git clone https://me:t0ken@example.com/x", "git clone https://me:[masked]@example.com/x"),
        ("curl -u bob:pw123 http://a", "curl -u bob:[masked] http://a"),
        ("mysql -u root -pswordfish db", "mysql -u root -p[masked] db"),
        ("DB_PASSWORD=swordfish ./run", "DB_PASSWORD=[masked] ./run"),
        ("tool --password swordfish -v", "tool --password [masked] -v"),
        ("Authorization: Bearer abcdefgh12345", "Authorization: Bearer [masked]"),
        ("echo swordfish | sudo -S id", "echo [masked] | sudo -S id"),
        ("root:$6$salt$abcdefghijk:1:", "root:[masked]:1:"),
        ("-----BEGIN PRIVATE KEY-----\nabc", "[masked]"),
        ("ls -l /srv && id", "ls -l /srv && id"),
        ("mkdir -p /tmp/a", "mkdir -p /tmp/a"),
        ("password:\nWelcome to the machine", "password:\nWelcome to the machine"),
    ],
)  # fmt: skip
def test_key_like_strings(text, expected):
    assert masking.mask_text(text) == expected
