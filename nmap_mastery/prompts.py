"""
Terminal prompts.

Short prompts (authorization, folder, start) are one line: ask_yes_no, ask_text.
Scan questions are a block: header with number and title, wrapped description, the
options, and a line that says exactly what to type: ask_question_yes_no, ask_question_choice.
Colors are used only on a terminal and never when NO_COLOR is set.
"""
import os
import shutil
import sys
import textwrap

INDENT = "    "


def _use_color() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _style(text: str, code: str) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if _use_color() else text


def bold(text: str) -> str:
    return _style(text, "1")


def dim(text: str) -> str:
    return _style(text, "2")


def green(text: str) -> str:
    return _style(text, "32")


def _width() -> int:
    return min(shutil.get_terminal_size((80, 24)).columns, 88)


def _print_source(doc_url: str) -> None:
    print(f"{INDENT}Docs: {doc_url}" if doc_url else f"{INDENT}No documentation link.")


def print_question_header(number: int, total: int, title: str, description: str) -> None:
    """Separator line, '[3/11] Title' and the description wrapped and indented."""
    print("\n" + dim("-" * _width()))
    print(bold(f"[{number}/{total}] {title}"))
    wrapped = textwrap.fill(description, width=_width() - len(INDENT),
                            initial_indent=INDENT, subsequent_indent=INDENT)
    print(dim(wrapped) + "\n")


def ask_question_yes_no(default: bool, doc_url: str = "") -> bool:
    """
    Answer line for a yes/no scan question.

    @param default: answer on a bare Enter
    @returns: True for yes
    """
    default_word = "yes" if default else "no"
    print(f"{INDENT}{bold('y')} = yes    {bold('n')} = no    "
          f"{bold('Enter')} = {green(default_word)} (default)    {bold('?')} = docs")
    while True:
        answer = input(f"{INDENT}> ").strip().lower()
        if answer == "":
            print(f"{INDENT}{dim('-> ' + default_word)}")
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        if answer == "?":
            _print_source(doc_url)
            continue
        print(f"{INDENT}Type y or n, or press Enter for {default_word}.")


def ask_question_choice(options: tuple[tuple[str, str], ...], default: str, doc_url: str = "") -> str:
    """
    Numbered options and an answer line for a choice scan question.

    @param options: (value, label) pairs
    @param default: value returned on a bare Enter
    @returns: the chosen value
    """
    values = [value for value, _ in options]
    value_width = max(len(value) for value in values)
    for number, (value, label) in enumerate(options, start=1):
        line = f"{number})  {value:<{value_width}}   {label}"
        if value == default:
            print(f"{INDENT}{green(line + '   <- default')}")
        else:
            print(f"{INDENT}{line}")
    default_number = values.index(default) + 1
    print(f"\n{INDENT}Type {bold(f'1-{len(options)}')}    "
          f"{bold('Enter')} = {green(str(default_number))} (default)    {bold('?')} = docs")
    while True:
        answer = input(f"{INDENT}> ").strip().lower()
        if answer == "":
            print(f"{INDENT}{dim('-> ' + default)}")
            return default
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return values[int(answer) - 1]
        if answer == "?":
            _print_source(doc_url)
            continue
        print(f"{INDENT}Type a number from 1 to {len(options)}, or press Enter for {default_number}.")


def ask_yes_no(question: str, default: bool, doc_url: str = "") -> bool:
    """
    One-line yes/no question. Enter returns the default, '?' prints the documentation link.

    @returns: True for yes
    """
    hint = "[Y/n]" if default else "[y/N]"
    while True:
        answer = input(f"{question} {hint} ").strip().lower()
        if answer == "":
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        if answer == "?":
            _print_source(doc_url)
            continue
        print("  Type y or n, or press Enter for the capital letter.")


def ask_text(question: str, default: str) -> str:
    """Ask for text. Enter returns the default."""
    suffix = f" [{default}]" if default else ""
    answer = input(f"{question}{suffix}: ").strip()
    return answer or default
