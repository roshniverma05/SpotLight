
"""Structured models for repository intelligence."""

from typing import Literal

from pydantic import BaseModel, Field


class Symbol(BaseModel):
    """A function, method or class defined in source code."""

    symbol_id: str
    name: str
    qualified_name: str
    module: str
    file_path: str

    kind: Literal[
        "function",
        "async_function",
        "class",
        "method",
        "async_method",
    ]

    line_start: int
    line_end: int

    parent_symbol_id: str | None = None

    parameters: list[str] = Field(
        default_factory=list
    )

    decorators: list[str] = Field(
        default_factory=list
    )


class ImportReference(BaseModel):
    """An import declaration found in a source file."""

    file_path: str
    source_module: str

    imported_module: str | None = None
    imported_name: str | None = None
    alias: str | None = None

    relative_level: int = 0
    line_number: int

    scope_symbol_id: str | None = None

    import_type: Literal[
        "import",
        "from_import",
    ]


class CallReference(BaseModel):
    """A syntactically observed function or method call."""

    file_path: str
    source_module: str

    caller_symbol_id: str | None = None

    callee_expression: str

    line_number: int
    column: int

    positional_argument_count: int = 0
    keyword_argument_count: int = 0


class SourceFileIndex(BaseModel):
    """Structural information extracted from one source file."""

    file_path: str
    module: str
    language: str

    line_count: int = 0

    symbols: list[Symbol] = Field(
        default_factory=list
    )

    imports: list[ImportReference] = Field(
        default_factory=list
    )

    calls: list[CallReference] = Field(
        default_factory=list
    )


class RepositoryIndex(BaseModel):
    """Repository-wide structural index."""

    files: list[SourceFileIndex] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )

    discovered_files: int = 0
    indexed_files: int = 0
    skipped_files: int = 0

    @property
    def symbol_count(self) -> int:
        return sum(
            len(file.symbols)
            for file in self.files
        )

    @property
    def import_count(self) -> int:
        return sum(
            len(file.imports)
            for file in self.files
        )

    @property
    def call_count(self) -> int:
        return sum(
            len(file.calls)
            for file in self.files
        )
