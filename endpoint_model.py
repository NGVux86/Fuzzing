from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional, Iterable, Callable
from urllib.parse import urlparse, parse_qsl


# --------------------------------------------------------------------------
# ENUM
# --------------------------------------------------------------------------

class ParamLocation(str, Enum):
    QUERY = "query"
    PATH = "path"
    FORM = "form"        # input nằm trong <form>, gửi qua body (urlencoded/multipart)
    BODY = "body"        # body không phải form, vd JSON gửi qua fetch/XHR
    DOM = "dom"           # tham số suy ra từ DOM / JS (vd input không nằm trong <form>)
    HEADER = "header"
    COOKIE = "cookie"
    OTHER = "other"


class InputType(str, Enum):
    TEXT = "text"
    PASSWORD = "password"
    EMAIL = "email"
    NUMBER = "number"
    HIDDEN = "hidden"
    FILE = "file"
    CHECKBOX = "checkbox"
    RADIO = "radio"
    SELECT = "select"
    TEXTAREA = "textarea"
    SEARCH = "search"
    URL = "url"
    DATE = "date"
    UNKNOWN = "unknown"


class HttpMethod(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


# --------------------------------------------------------------------------
# PARAMETER
# --------------------------------------------------------------------------

@dataclass
class Parameter:
    name: str
    location: ParamLocation = ParamLocation.QUERY
    value: Optional[str] = None
    input_type: InputType = InputType.UNKNOWN
    attributes: dict = field(default_factory=dict)

    # ---- thuộc tính tính toán tiện cho module lọc sau này ----

    @property
    def is_file(self) -> bool:
        return self.input_type == InputType.FILE

    @property
    def is_required(self) -> bool:
        return bool(self.attributes.get("required"))

    @property
    def looks_numeric(self) -> bool:
        """Giá trị hiện tại trông như số (gợi ý ứng viên tốt cho SQLi kiểu ?id=1)."""
        if self.value is None:
            return False
        return self.value.strip().lstrip("-").isdigit()

    @property
    def accepted_file_types(self) -> list[str]:
        """Danh sách phần mở rộng/MIME cho phép, lấy từ attribute 'accept' (nếu có)."""
        accept = self.attributes.get("accept", "")
        if not accept:
            return []
        return [a.strip() for a in accept.split(",") if a.strip()]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["location"] = self.location.value
        d["input_type"] = self.input_type.value
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Parameter":
        return cls(
            name=d["name"],
            location=ParamLocation(d.get("location", "query")),
            value=d.get("value"),
            input_type=InputType(d.get("input_type", "unknown")),
            attributes=d.get("attributes", {}) or {},
        )


# --------------------------------------------------------------------------
# FORM
# --------------------------------------------------------------------------

@dataclass
class Form:
    action: str
    method: HttpMethod = HttpMethod.GET
    enctype: str = "application/x-www-form-urlencoded"
    selector: Optional[str] = None
    parameters: list[Parameter] = field(default_factory=list)

    @property
    def is_multipart(self) -> bool:
        return "multipart/form-data" in self.enctype.lower()

    @property
    def is_post(self) -> bool:
        return self.method == HttpMethod.POST

    @property
    def has_file_input(self) -> bool:
        return any(p.is_file for p in self.parameters)

    @property
    def file_parameters(self) -> list[Parameter]:
        return [p for p in self.parameters if p.is_file]

    @property
    def text_parameters(self) -> list[Parameter]:
        """Tham số dạng văn bản, dùng được cho SQLi/XSS (loại trừ file, checkbox...)."""
        excluded = {InputType.FILE, InputType.CHECKBOX, InputType.RADIO}
        return [p for p in self.parameters if p.input_type not in excluded]

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "method": self.method.value,
            "enctype": self.enctype,
            "selector": self.selector,
            "parameters": [p.to_dict() for p in self.parameters],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Form":
        return cls(
            action=d["action"],
            method=HttpMethod(d.get("method", "GET")),
            enctype=d.get("enctype", "application/x-www-form-urlencoded"),
            selector=d.get("selector"),
            parameters=[Parameter.from_dict(p) for p in d.get("parameters", [])],
        )


# --------------------------------------------------------------------------
# ENDPOINT
# --------------------------------------------------------------------------

@dataclass
class Endpoint:
    url: str
    parameters: list[Parameter] = field(default_factory=list)   # tham số độc lập (query/path/header/cookie...)
    forms: list[Form] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)                 # depth, status_code, content_type, method...

    # ---- helper nội bộ ----

    @property
    def all_parameters(self) -> list[Parameter]:
        """Gộp parameter độc lập + parameter trong mọi form, dùng để lọc nhanh."""
        result = list(self.parameters)
        for f in self.forms:
            result.extend(f.parameters)
        return result

    # ---- 3 thuộc tính bạn yêu cầu ----

    @property
    def has_param(self) -> bool:
        return len(self.all_parameters) > 0

    @property
    def has_query_string(self) -> bool:
        if any(p.location == ParamLocation.QUERY for p in self.parameters):
            return True
        return bool(urlparse(self.url).query)

    @property
    def has_file_input(self) -> bool:
        return any(p.is_file for p in self.all_parameters)

    # ---- thuộc tính bổ sung, hữu ích cho việc lọc trước khi vào module chuyên biệt ----

    @property
    def has_form(self) -> bool:
        return len(self.forms) > 0

    @property
    def has_post_form(self) -> bool:
        return any(f.is_post for f in self.forms)

    @property
    def has_multipart_form(self) -> bool:
        return any(f.is_multipart for f in self.forms)

    @property
    def param_count(self) -> int:
        return len(self.all_parameters)

    @property
    def method(self) -> str:
        """Method chính của endpoint khi coi như 1 request độc lập (vd GET trang có query).
        Nếu endpoint có form POST thì fuzzing form thường quan trọng hơn GET của chính URL."""
        return self.metadata.get("method", "GET")

    @property
    def status_code(self) -> Optional[int]:
        return self.metadata.get("status_code")

    @property
    def content_type(self) -> Optional[str]:
        return self.metadata.get("content_type")

    @property
    def depth(self) -> Optional[int]:
        return self.metadata.get("depth")

    def query_parameters(self) -> list[Parameter]:
        """Tham số query, tự suy ra từ chuỗi query trên URL nếu self.parameters chưa có."""
        explicit = [p for p in self.parameters if p.location == ParamLocation.QUERY]
        if explicit:
            return explicit
        return [
            Parameter(name=k, location=ParamLocation.QUERY, value=v)
            for k, v in parse_qsl(urlparse(self.url).query, keep_blank_values=True)
        ]

    # ---- khoá định danh để dedup khi gộp kết quả từ nhiều lần quét ----

    @property
    def dedup_key(self) -> tuple:
        path = urlparse(self.url).path
        return (path, self.method)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "parameters": [p.to_dict() for p in self.parameters],
            "forms": [f.to_dict() for f in self.forms],
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Endpoint":
        return cls(
            url=d["url"],
            parameters=[Parameter.from_dict(p) for p in d.get("parameters", [])],
            forms=[Form.from_dict(f) for f in d.get("forms", [])],
            metadata=d.get("metadata", {}),
        )

    def __repr__(self) -> str:
        return (
            f"Endpoint(url={self.url!r}, params={self.param_count}, "
            f"forms={len(self.forms)}, has_file={self.has_file_input})"
        )


# --------------------------------------------------------------------------
# COLLECTION: wrapper tiện lọc hàng loạt trước khi đưa vào module chuyên biệt
# --------------------------------------------------------------------------

class EndpointCollection:
    """Danh sách Endpoint kèm các hàm lọc dựng sẵn.

    Module chuyên biệt (SQLi/XSS/Upload...) chỉ cần gọi:
        candidates = collection.with_query_params()
    thay vì tự viết vòng lặp lọc mỗi lần.
    """

    def __init__(self, endpoints: Optional[Iterable[Endpoint]] = None):
        self._items: list[Endpoint] = list(endpoints) if endpoints else []

    # ---- thao tác cơ bản ----
    def add(self, endpoint: Endpoint) -> None:
        self._items.append(endpoint)

    def extend(self, endpoints: Iterable[Endpoint]) -> None:
        self._items.extend(endpoints)

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self):
        return iter(self._items)

    def __getitem__(self, idx):
        return self._items[idx]

    # ---- bộ lọc dùng chung, không gắn với loại lỗ hổng cụ thể ----

    def filter(self, predicate: Callable[[Endpoint], bool]) -> "EndpointCollection":
        return EndpointCollection(e for e in self._items if predicate(e))

    def with_params(self) -> "EndpointCollection":
        return self.filter(lambda e: e.has_param)

    def with_query_params(self) -> "EndpointCollection":
        return self.filter(lambda e: e.has_query_string)

    def with_forms(self) -> "EndpointCollection":
        return self.filter(lambda e: e.has_form)

    def with_post_forms(self) -> "EndpointCollection":
        return self.filter(lambda e: e.has_post_form)

    def with_file_input(self) -> "EndpointCollection":
        return self.filter(lambda e: e.has_file_input)

    def with_multipart_form(self) -> "EndpointCollection":
        return self.filter(lambda e: e.has_multipart_form)

    # ---- gợi ý sẵn theo nhóm lỗ hổng đang ưu tiên ----
    # Lưu ý: đây CHỈ là bước lọc endpoint ứng viên bằng các thuộc tính sẵn có,
    # KHÔNG phải logic chọn tham số cụ thể hay sinh FUZZ — việc đó thuộc về
    # module chuyên biệt của từng loại lỗ hổng.

    def candidates_for_sqli(self) -> "EndpointCollection":
        """Ứng viên SQLi: mọi endpoint có ít nhất một parameter — query, path, form
        (bất kể GET hay POST), hay DOM — vì SQLi có thể xảy ra ở bất kỳ tham số nào,
        kể cả form dùng method GET mà trước đây bị bỏ sót."""
        return self.filter(lambda e: e.has_param)

    def candidates_for_xss(self) -> "EndpointCollection":
        """Ứng viên XSS: có tham số dạng văn bản hiển thị được (loại trừ file),
        ưu tiên endpoint có query string hoặc form GET/POST thông thường."""
        def ok(e: Endpoint) -> bool:
            if not e.has_param:
                return False
            text_params = [p for p in e.all_parameters if p.input_type != InputType.FILE]
            return len(text_params) > 0
        return self.filter(ok)

    def candidates_for_file_upload(self) -> "EndpointCollection":
        """Ứng viên File Upload: form có input type=file hoặc enctype multipart."""
        return self.filter(lambda e: e.has_file_input or e.has_multipart_form)

    def to_list(self) -> list[Endpoint]:
        return list(self._items)

    def to_dict_list(self) -> list[dict]:
        return [e.to_dict() for e in self._items]

    def __repr__(self) -> str:
        return f"EndpointCollection({len(self._items)} endpoints)"
