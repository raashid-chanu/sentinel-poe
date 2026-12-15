from typing import Optional
import tree_sitter_python as tspython
from tree_sitter import Language, Parser

PY_LANGUAGE = Language(tspython.language())


class ASTLocator:
    def __init__(self):
        self.parser = Parser(PY_LANGUAGE)

    def extract_function(self, source_code: str, target_function: str) -> Optional[str]:
        """Returns the exact source code of target_function if it exists, else None."""
        tree = self.parser.parse(bytes(source_code, "utf8"))
        root = tree.root_node

        def _walk(node):
            if node.type == "function_definition":
                name_node = node.child_by_field_name("name")
                if name_node and name_node.text.decode("utf8") == target_function:
                    return node.text.decode("utf8")
            for child in node.children:
                found = _walk(child)
                if found:
                    return found
            return None

        return _walk(root)
