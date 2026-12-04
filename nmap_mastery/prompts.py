"""Terminal prompts: yes/no and choices with '?' for the documentation link, text with a default."""


def _print_source(doc_url: str) -> None:
    print(f"  Source: {doc_url}" if doc_url else "  No documentation link.")


def ask_yes_no(question: str, default: bool, doc_url: str = "") -> bool:
    """
    Ask a yes/no question. Enter returns the default, '?' prints the documentation link.

    @param question: question text
    @param default: answer returned on a bare Enter
    @param doc_url: documentation link
    @returns: True for yes
    """
    hint = "[Y/n/?]" if default else "[y/N/?]"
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
        print("  Type y, n or ?")


def ask_choice(question: str, options: tuple[tuple[str, str], ...], default: str,
               doc_url: str = "") -> str:
    """
    Ask to pick one option by number. Enter returns the default, '?' prints the documentation link.

    @param options: (value, label) pairs
    @param default: value returned on a bare Enter
    @returns: the chosen value
    """
    values = [value for value, _ in options]
    print(question)
    for number, (value, label) in enumerate(options, start=1):
        marker = "*" if value == default else " "
        print(f" {marker}{number}) {value:<17} {label}")
    default_number = values.index(default) + 1
    while True:
        answer = input(f"Choice [1-{len(options)}, Enter = {default_number}, ?]: ").strip().lower()
        if answer == "":
            return default
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return values[int(answer) - 1]
        if answer == "?":
            _print_source(doc_url)
            continue
        print(f"  Type a number from 1 to {len(options)} or ?")


def ask_text(question: str, default: str) -> str:
    """Ask for text. Enter returns the default."""
    suffix = f" [{default}]" if default else ""
    answer = input(f"{question}{suffix}: ").strip()
    return answer or default
