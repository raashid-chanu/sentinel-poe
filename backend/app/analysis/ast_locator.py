from typing import Optional
import tree_sitter_python as tspython
import tree_sitter_c as tsc
from tree_sitter import Language, Parser

PY_LANGUAGE = Language(tspython.language())
C_LANGUAGE = Language(tsc.language())


class ASTLocator:
    def __init__(self):
        self.py_parser = Parser(PY_LANGUAGE)
        self.c_parser = Parser(C_LANGUAGE)

    def extract_function(
        self,
        source_code: str,
        target_function: str,
        language: str = "python",
    ) -> Optional[str]:
        """Returns the exact source code of target_function for Python or C/C++, else None."""
        parser = self.c_parser if language in ("c", "cpp") else self.py_parser
        tree = parser.parse(bytes(source_code, "utf8"))
        root = tree.root_node

        def _extract_c_name(decl_node) -> Optional[str]:
            if decl_node is None:
                return None
            if decl_node.type == "identifier":
                return decl_node.text.decode("utf8")
            for child in decl_node.children:
                res = _extract_c_name(child)
                if res:
                    return res
            return None

        def _walk(node):
            if node.type == "function_definition":
                if language in ("c", "cpp"):
                    decl = node.child_by_field_name("declarator")
                    if _extract_c_name(decl) == target_function:
                        return node.text.decode("utf8")
                else:
                    name_node = node.child_by_field_name("name")
                    if name_node and name_node.text.decode("utf8") == target_function:
                        return node.text.decode("utf8")
            for child in node.children:
                found = _walk(child)
                if found:
                    return found
            return None

        return _walk(root)
