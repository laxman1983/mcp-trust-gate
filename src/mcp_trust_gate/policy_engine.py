from __future__ import annotations

import os
import ipaddress
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator


class ArgumentRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str | None = None
    max_length: int | None = Field(default=None, ge=0)
    enum: list[Any] | None = None
    regex: str | None = None
    format: str | None = None
    allowed_path_prefixes: list[str] | None = None
    allowed_domains: list[str] | None = None
    properties: dict[str, ArgumentRule] | None = None
    items: ArgumentRule | None = None

    @model_validator(mode="after")
    def validate_regex(self) -> "ArgumentRule":
        if self.regex is not None:
            try:
                re.compile(self.regex)
            except re.error as exc:
                raise ValueError(f"Invalid argument regex: {exc}") from exc
        return self


class ToolPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    max_calls: int | None = Field(default=None, ge=0)
    allowed_args: dict[str, ArgumentRule] = Field(default_factory=dict)
    require_human_approval: bool = False
    allowed_meta_keys: list[str] = Field(default_factory=list)
    strip_untrusted_meta: bool = True


class CallChainRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    after_tools: list[str] = Field(min_length=1)
    before_tools: list[str] = Field(min_length=1)
    window: int = Field(default=5, ge=1)
    action: Literal["block", "require_human_approval"] = "require_human_approval"


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fail_closed: bool = True
    block_unpinned_tools: bool = True
    auto_pin_clean_tools: bool = False
    scan_tool_outputs: bool = True
    max_description_length: int = Field(default=4000, ge=0)
    max_calls_per_session: int | None = Field(default=None, ge=0)
    max_identical_calls_per_session: int = Field(default=3, ge=1)
    max_session_history: int = Field(default=50, ge=1)
    call_chain_rules: list[CallChainRule] = Field(default_factory=list)
    blocked_phrases: list[str] = Field(default_factory=list)
    blocked_regexes: list[str] = Field(default_factory=list)
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)

    @classmethod
    def from_yaml(cls, path: str | Path) -> "Policy":
        policy_path = Path(path)
        try:
            loaded = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ValueError(f"Cannot load policy {policy_path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ValueError(f"Policy must be a YAML mapping: {policy_path}")
        try:
            return cls.model_validate(loaded)
        except ValidationError as exc:
            raise ValueError(f"Invalid policy {policy_path}: {exc}") from exc


def validate_arguments(
    arguments: dict[str, Any],
    policy: ToolPolicy,
    input_schema: dict[str, Any] | None = None,
) -> str | None:
    unexpected = set(arguments) - set(policy.allowed_args)
    if unexpected:
        return f"unexpected argument(s): {', '.join(sorted(map(str, unexpected)))}"

    if input_schema is not None:
        schema_error = validate_input_schema(arguments, input_schema)
        if schema_error:
            return schema_error

    for name, rule in policy.allowed_args.items():
        if name not in arguments:
            continue
        error = _validate_rule(name, arguments[name], rule)
        if error:
            return error
    return None


def validate_input_schema(arguments: dict[str, Any], input_schema: dict[str, Any]) -> str | None:
    return _validate_schema(arguments, input_schema, "arguments")


def _validate_rule(name: str, value: Any, rule: ArgumentRule) -> str | None:
    if rule.type and not _matches_type(value, rule.type):
        return f"argument {name!r} must be of type {rule.type}"
    if isinstance(value, str):
        if rule.max_length is not None and len(value) > rule.max_length:
            return f"argument {name!r} exceeds max_length"
        if rule.enum is not None and value not in rule.enum:
            return f"argument {name!r} is not an allowed value"
        if rule.regex is not None and re.fullmatch(rule.regex, value) is None:
            return f"argument {name!r} does not match its required pattern"
    elif rule.enum is not None and value not in rule.enum:
        return f"argument {name!r} is not an allowed value"

    if rule.format == "path":
        error = _validate_path(name, value, rule.allowed_path_prefixes or [])
        if error:
            return error
    elif rule.format == "https_url":
        error = _validate_url(name, value, rule.allowed_domains or [])
        if error:
            return error

    if isinstance(value, Mapping) and rule.properties is not None:
        unexpected = set(value) - set(rule.properties)
        if unexpected:
            return f"argument {name!r} contains unexpected key(s): {', '.join(sorted(map(str, unexpected)))}"
        for key, child_rule in rule.properties.items():
            if key in value:
                error = _validate_rule(f"{name}.{key}", value[key], child_rule)
                if error:
                    return error
    elif isinstance(value, list) and rule.items is not None:
        for index, child in enumerate(value):
            error = _validate_rule(f"{name}[{index}]", child, rule.items)
            if error:
                return error
    return None


def _validate_schema(value: Any, schema: dict[str, Any], path: str) -> str | None:
    required = schema.get("required", [])
    if not isinstance(required, list) or any(not isinstance(item, str) for item in required):
        return f"{path} has an invalid required schema declaration"
    properties = schema.get("properties", {})
    if not isinstance(properties, dict) or any(
        not isinstance(key, str) or not isinstance(child, dict)
        for key, child in properties.items()
    ):
        return f"{path} has an invalid properties schema"
    additional = schema.get("additionalProperties", True)
    if not isinstance(additional, (bool, dict)):
        return f"{path} has an invalid additionalProperties schema"
    if "items" in schema and not isinstance(schema["items"], dict):
        return f"{path} has an invalid items schema"

    expected_type = schema.get("type")
    if expected_type is not None:
        expected_types = expected_type if isinstance(expected_type, list) else [expected_type]
        supported_types = {"string", "integer", "number", "boolean", "object", "array", "null"}
        if (
            not expected_types
            or any(not isinstance(item, str) or item not in supported_types for item in expected_types)
        ):
            return f"{path} has an invalid schema type"
        if not any(_matches_type(value, item) for item in expected_types):
            return f"{path} must be of type {' or '.join(expected_types)}"

    if "enum" in schema:
        if not isinstance(schema["enum"], list):
            return f"{path} has an invalid enum schema"
        if value not in schema["enum"]:
            return f"{path} is not an allowed schema value"

    if isinstance(value, Mapping):
        missing = [key for key in required if key not in value]
        if missing:
            return f"{path} is missing required field(s): {', '.join(missing)}"
        for key, child in value.items():
            child_schema = properties.get(key)
            if child_schema is None:
                if additional is False:
                    return f"{path} contains unexpected field {key!r}"
                if isinstance(additional, dict):
                    child_schema = additional
            if child_schema is not None:
                error = _validate_schema(child, child_schema, f"{path}.{key}")
                if error:
                    return error
    elif isinstance(value, list) and "items" in schema:
        item_schema = schema["items"]
        for index, child in enumerate(value):
            error = _validate_schema(child, item_schema, f"{path}[{index}]")
            if error:
                return error
    elif isinstance(value, str):
        for constraint in ("minLength", "maxLength"):
            if constraint in schema and (
                not isinstance(schema[constraint], int)
                or isinstance(schema[constraint], bool)
                or schema[constraint] < 0
            ):
                return f"{path} has an invalid {constraint} constraint"
        if "minLength" in schema and len(value) < schema["minLength"]:
            return f"{path} is shorter than the schema minimum"
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            return f"{path} exceeds the schema maximum length"
        if "pattern" in schema:
            if not isinstance(schema["pattern"], str):
                return f"{path} has an invalid schema pattern"
            try:
                matched = re.search(schema["pattern"], value)
            except re.error:
                return f"{path} has an invalid schema pattern"
            if matched is None:
                return f"{path} does not match the schema pattern"
    return None


def _matches_type(value: Any, expected: str) -> bool:
    type_map = {
        "string": lambda item: isinstance(item, str),
        "integer": lambda item: isinstance(item, int) and not isinstance(item, bool),
        "number": lambda item: isinstance(item, (int, float)) and not isinstance(item, bool),
        "boolean": lambda item: isinstance(item, bool),
        "object": lambda item: isinstance(item, Mapping),
        "array": lambda item: isinstance(item, list),
        "null": lambda item: item is None,
    }
    if expected not in type_map:
        return False
    return type_map[expected](value)


def _validate_path(name: str, value: Any, prefixes: list[str]) -> str | None:
    if not isinstance(value, str):
        return f"argument {name!r} must be a path string"
    normalized_separators = value.replace("\\", "/")
    if any("~" in part or part == ".." for part in normalized_separators.split("/")):
        return f"argument {name!r} contains a disallowed path traversal"
    normalized = os.path.normpath(value)
    if prefixes:
        try:
            resolved_value = Path(normalized).resolve(strict=False)
        except (OSError, RuntimeError, ValueError):
            return f"argument {name!r} could not be resolved safely"
        allowed = False
        for prefix in prefixes:
            try:
                resolved_prefix = Path(os.path.normpath(prefix)).resolve(strict=False)
                allowed = os.path.commonpath([str(resolved_value), str(resolved_prefix)]) == str(resolved_prefix)
            except (OSError, RuntimeError, ValueError):
                allowed = False
            if allowed:
                break
        if not allowed:
            return f"argument {name!r} is outside allowed path prefixes"
    return None


def _validate_url(name: str, value: Any, domains: list[str]) -> str | None:
    if not isinstance(value, str):
        return f"argument {name!r} must be a URL string"
    try:
        parsed = urlparse(value)
        hostname = parsed.hostname
        parsed.port
    except ValueError:
        return f"argument {name!r} must be a valid HTTPS URL"
    if parsed.scheme.lower() != "https" or not hostname or parsed.username or parsed.password:
        return f"argument {name!r} must be a valid HTTPS URL"
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        return f"argument {name!r} uses a non-public IP address"
    if not domains:
        return f"argument {name!r} has no configured allowed domains"
    host = hostname.rstrip(".").casefold()
    allowed = False
    for configured_domain in domains:
        domain = configured_domain.rstrip(".").casefold()
        if domain.startswith("*."):
            suffix = domain[1:]
            if host.endswith(suffix) and host != domain[2:]:
                allowed = True
                break
        elif host == domain:
            allowed = True
            break
    if not allowed:
        return f"argument {name!r} uses a domain that is not allowed"
    return None
