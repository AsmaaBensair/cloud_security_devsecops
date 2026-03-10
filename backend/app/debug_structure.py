# debug_structure.py
import os


def explore_structure(start_path="."):
    for root, dirs, files in os.walk(start_path):
        level = root.replace(start_path, "").count(os.sep)
        indent = " " * 2 * level
        print(f"{indent}{os.path.basename(root)}/")
        subindent = " " * 2 * (level + 1)
        for file in files:
            if file.endswith(".html") or file.endswith(".py"):
                print(f"{subindent}{file}")


if __name__ == "__main__":
    print("Structure depuis:", os.path.abspath("."))
    explore_structure(".")
