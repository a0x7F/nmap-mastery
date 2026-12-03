"""Terminal prompts: yes/no with '?' help, text with a default, preset choice."""


def ask_yes_no(question: str, default: bool, help_text: str = "", doc_url: str = "") -> bool:
    """
    Ask a yes/no question. Enter returns the default, '?' prints help.

    @param question: question text
    @param default: answer returned on a bare Enter
    @param help_text: step description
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
            print(f"  {help_text or 'No description.'}")
            if doc_url:
                print(f"  Source: {doc_url}")
            continue
        print("  Type y, n or ?")


def ask_text(question: str, default: str) -> str:
    """Ask for text. Enter returns the default."""
    suffix = f" [{default}]" if default else ""
    answer = input(f"{question}{suffix}: ").strip()
    return answer or default


def ask_preset(descriptions: dict[str, str]) -> str:
    """List presets and return the chosen name. Enter selects balanced."""
    names = list(descriptions)
    for number, name in enumerate(names, start=1):
        print(f"  {number}) {name:<11} {descriptions[name]}")
    while True:
        answer = input("Preset [1-3, Enter = 2]: ").strip().lower()
        if answer == "":
            return "balanced"
        if answer.isdigit() and 1 <= int(answer) <= len(names):
            return names[int(answer) - 1]
        if answer in descriptions:
            return answer
        print("  Type a number or a preset name.")
