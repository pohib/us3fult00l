import pytest

from vre.core.exceptions import ScanParseError
from vre.core.models import ScanInput
from vre.input.parser import parse_scan
from vre.input.source_analysis import analyze_configuration, analyze_python_source


def test_tainted_request_value_reaches_shell_sink() -> None:
    findings = analyze_python_source(
        "def view(request):\n"
        "    command = request.GET.get('cmd')\n"
        "    subprocess.run(command, shell=True)\n",
        "views.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-78"]
    assert findings[0].raw["location"]["line"] == 3


def test_tainted_request_value_reaches_dynamic_sql_sink() -> None:
    findings = analyze_python_source(
        "def view(request):\n"
        "    query = 'SELECT * FROM users WHERE name=' + request.GET['name']\n"
        "    cursor.execute(query)\n",
        "views.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-89"]


def test_tainted_request_argument_flows_into_same_module_helper_sink() -> None:
    findings = analyze_python_source(
        "def run_command(command):\n"
        "    subprocess.run(command, shell=True)\n"
        "def view(request):\n"
        "    run_command(request.GET.get('cmd'))\n",
        "views.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-78"]
    assert findings[0].raw["location"]["line"] == 2


def test_tainted_helper_return_flows_into_caller_sink() -> None:
    findings = analyze_python_source(
        "def extract(value):\n"
        "    return value\n"
        "def view(request):\n"
        "    command = extract(request.GET.get('cmd'))\n"
        "    subprocess.run(command, shell=True)\n",
        "views.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-78"]
    assert findings[0].raw["location"]["line"] == 5



def test_tainted_keyword_and_keyword_only_arguments_reach_helper_sink() -> None:
    findings = analyze_python_source(
        "def run_command(*, command):\n"
        "    subprocess.run(command, shell=True)\n"
        "def view(request):\n"
        "    run_command(command=request.GET.get('cmd'))\n",
        "views.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-78"]
    assert findings[0].raw["location"]["line"] == 2


def test_tainted_positional_only_argument_reaches_helper_sink() -> None:
    findings = analyze_python_source(
        "def run_command(command, /):\n"
        "    subprocess.run(command, shell=True)\n"
        "def view(request):\n"
        "    run_command(request.GET.get('cmd'))\n",
        "views.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-78"]
    assert findings[0].raw["location"]["line"] == 2
def test_parameterized_sql_does_not_create_sql_injection_candidate() -> None:
    findings = analyze_python_source(
        "def view(request):\n"
        "    cursor.execute('SELECT * FROM users WHERE name=%s', [request.GET['name']])\n",
        "views.py",
    )
    assert findings == []


def test_import_aliases_resolve_shell_sinks_and_redirects() -> None:
    findings = analyze_python_source(
        "import subprocess as sp\n"
        "from django.shortcuts import redirect as go\n"
        "def view(request):\n"
        "    command = request.GET.get('cmd')\n"
        "    sp.run(command, shell=True)\n"
        "    go(request.GET.get('next'))\n",
        "views.py",
    )
    assert {item.cwe_ids[0] for item in findings} == {"CWE-78", "CWE-601"}


def test_from_import_alias_resolves_direct_shell_function() -> None:
    findings = analyze_python_source(
        "from subprocess import run as execute\n"
        "def view(request):\n"
        "    execute(request.GET.get('cmd'), shell=True)\n",
        "views.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-78"]


def test_import_aliases_are_used_by_deserialization_rules() -> None:
    findings = analyze_python_source(
        "from pickle import loads as decode\n"
        "decode(payload)\n",
        "loader.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-502"]



def test_import_aliases_are_used_by_dataflow_and_interprocedural_passes() -> None:
    findings = analyze_python_source(
        "from subprocess import run as execute\n"
        "def launch(command):\n"
        "    execute(command, shell=True)\n"
        "def view(request):\n"
        "    launch(request.GET.get('cmd'))\n",
        "views.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-78"]
    assert findings[0].raw["location"]["line"] == 3


def test_aliased_redirect_sink_is_detected_after_local_assignment() -> None:
    findings = analyze_python_source(
        "from django.shortcuts import redirect as go\n"
        "def view(request):\n"
        "    destination = request.GET.get('next')\n"
        "    go(destination)\n",
        "views.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-601"]


def test_tainted_redirect_and_eval_are_reported() -> None:
    findings = analyze_python_source(
        "def view(request):\n"
        "    target = request.GET.get('next')\n"
        "    return redirect(target)\n"
        "def calculate(request):\n"
        "    value = request.POST.get('expr')\n"
        "    return eval(value)\n",
        "views.py",
    )
    assert {item.cwe_ids[0] for item in findings} == {"CWE-601", "CWE-95"}


def test_python_ast_detects_django_settings_and_redacts_secret() -> None:
    findings = analyze_python_source(
        'SECRET_KEY = "super-secret-value"\nDEBUG = True\n'
        "SESSION_COOKIE_SECURE = False\nALLOWED_HOSTS = ['*']\n",
        "settings.py",
    )
    assert {item.cwe_ids[0] for item in findings} == {"CWE-798", "CWE-16", "CWE-614"}
    assert all("super-secret-value" not in item.model_dump_json() for item in findings)


def test_csrf_exempt_is_a_low_confidence_review_candidate() -> None:
    findings = analyze_python_source(
        "from django.views.decorators.csrf import csrf_exempt\n"
        "@csrf_exempt\ndef update(request):\n    return None\n",
        "views.py",
    )
    assert [item.cwe_ids[0] for item in findings] == ["CWE-352"]
    assert findings[0].raw["confidence"] == "low"


def test_safe_patterns_do_not_create_shell_or_yaml_false_positive() -> None:
    findings = analyze_python_source(
        'import subprocess\nimport yaml\nsubprocess.run(["tool", value], shell=False)\n'
        "yaml.load(data, Loader=yaml.SafeLoader)\n",
        "safe.py",
    )
    assert findings == []


def test_configuration_analyzer_detects_values_without_leaking_them() -> None:
    findings = analyze_configuration(
        "API_KEY=top-secret\nDEBUG=true\nALLOWED_HOSTS=*\nSESSION_COOKIE_SECURE=False\n", ".env"
    )
    assert {item.cwe_ids[0] for item in findings} == {"CWE-798", "CWE-16", "CWE-614"}
    assert all("top-secret" not in item.model_dump_json() for item in findings)


def test_source_code_format_uses_standard_scan_import_path() -> None:
    result = parse_scan(ScanInput(raw_text="import os\nos.system(request.GET.get('cmd'))\n",
                                  format="source_code", source_name="module.py"))
    assert result.parser == "source_code"
    assert result.source_name == "module.py"
    assert result.findings[0].cwe_ids == ["CWE-78"]


def test_invalid_python_source_is_rejected() -> None:
    with pytest.raises(ScanParseError):
        analyze_python_source("def broken(:\n", "broken.py")


def test_configuration_placeholders_are_not_reported_as_hard_coded_secrets() -> None:
    config = "SECRET_KEY=" + "$" + "{secret}\nAPI_KEY=" + "$" + "{vault}\nPASSWORD=replace_me\n"
    assert analyze_configuration(config, ".env") == []


def test_csrf_exempt_function_finding_includes_resolved_django_route() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "@csrf_exempt\n"
        "def update(request):\n"
        "    return None\n"
        "urlpatterns = [path('account/update/', update, name='update')]\n",
        "urls.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["django_route_context"] == {
        "view": "update",
        "patterns": ["account/update/"],
        "resolution": "static_same_module",
    }


def test_django_route_resolves_class_based_view_as_view() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.utils.decorators import method_decorator\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "@method_decorator(csrf_exempt, name='dispatch')\n"
        "class UpdateView:\n"
        "    def post(self, request):\n"
        "        return None\n"
        "urlpatterns = [path('account/update/', UpdateView.as_view())]\n",
        "urls.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["django_route_context"]["view"] == "UpdateView"
    assert csrf.raw["django_route_context"]["patterns"] == ["account/update/"]


def test_django_inline_include_patterns_are_joined_without_execution() -> None:
    findings = analyze_python_source(
        "from django.urls import include, path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "@csrf_exempt\n"
        "def item_list(request):\n"
        "    return None\n"
        "api_patterns = [path('items/', item_list)]\n"
        "urlpatterns = [path('api/', include(api_patterns))]\n",
        "urls.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["django_route_context"]["patterns"] == ["api/items/"]


def test_class_based_view_method_findings_inherit_class_route_context() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class UpdateView:\n"
        "    @csrf_exempt\n"
        "    def post(self, request):\n"
        "        return None\n"
        "urlpatterns = [path('account/update/', UpdateView.as_view())]\n",
        "urls.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["django_route_context"]["view"] == "UpdateView"
    assert csrf.raw["django_route_context"]["patterns"] == ["account/update/"]


def test_django_route_map_resolves_import_aliases_for_path_and_view() -> None:
    findings = analyze_python_source(
        "from django.urls import path as route\n"
        "from django.views.decorators.csrf import csrf_exempt as no_csrf\n"
        "@no_csrf\n"
        "def update(request):\n"
        "    return None\n"
        "urlpatterns = [route('account/update/', update)]\n",
        "urls.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["django_route_context"]["patterns"] == ["account/update/"]



def test_django_route_context_records_authentication_and_permission_decorators() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.contrib.auth.decorators import login_required, permission_required\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "@login_required\n"
        "@permission_required('billing.change_invoice')\n"
        "@csrf_exempt\n"
        "def update_invoice(request):\n"
        "    return None\n"
        "urlpatterns = [path('invoice/update/', update_invoice)]\n",
        "urls.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["django_security_context"] == {
        "authentication_decorators": [
            "django.contrib.auth.decorators.login_required"
        ],
        "authorization_decorators": [
            "django.contrib.auth.decorators.permission_required"
        ],
    }


def test_django_route_context_records_class_based_authentication_mixins() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.contrib.auth.mixins import "
        "LoginRequiredMixin, PermissionRequiredMixin\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceView(LoginRequiredMixin, PermissionRequiredMixin):\n"
        "    @csrf_exempt\n"
        "    def post(self, request):\n"
        "        return None\n"
        "urlpatterns = [path('invoice/update/', InvoiceView.as_view())]\n",
        "urls.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["django_security_context"] == {
        "authentication_mixins": [
            "django.contrib.auth.mixins.LoginRequiredMixin"
        ],
        "authorization_mixins": [
            "django.contrib.auth.mixins.PermissionRequiredMixin"
        ],
    }


def test_drf_route_context_records_viewset_permissions_and_authentication() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from rest_framework.views import APIView\n"
        "from rest_framework.permissions import "
        "IsAuthenticated, DjangoModelPermissions\n"
        "from rest_framework.authentication import SessionAuthentication\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceView(APIView):\n"
        "    permission_classes = [IsAuthenticated, DjangoModelPermissions]\n"
        "    authentication_classes = [SessionAuthentication]\n"
        "    @csrf_exempt\n"
        "    def post(self, request):\n"
        "        return None\n"
        "urlpatterns = [path('api/invoices/', InvoiceView.as_view())]\n",
        "api.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["drf_security_context"] == {
        "permission_classes": [
            "rest_framework.permissions.DjangoModelPermissions",
            "rest_framework.permissions.IsAuthenticated",
        ],
        "authentication_classes": [
            "rest_framework.authentication.SessionAuthentication"
        ],
    }


def test_drf_action_decorator_permission_overrides_are_recorded() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from rest_framework.viewsets import ViewSet\n"
        "from rest_framework.decorators import action\n"
        "from rest_framework.permissions import IsAdminUser\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    @action(detail=True, methods=['post'], "
        "permission_classes=[IsAdminUser])\n"
        "    @csrf_exempt\n"
        "    def approve(self, request, pk=None):\n"
        "        return None\n"
        "urlpatterns = [path('api/invoices/', InvoiceViewSet.as_view({'post': 'approve'}))]\n",
        "api.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["drf_security_context"] == {
        "action_permission_classes": [
            "rest_framework.permissions.IsAdminUser"
        ]
    }


def test_drf_viewset_lookup_and_serializer_context_are_recorded() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework.viewsets import ModelViewSet\n"
        "from rest_framework.decorators import action\n"
        "from .serializers import InvoiceSerializer\n"
        "class InvoiceViewSet(ModelViewSet):\n"
        "    lookup_field = 'public_id'\n"
        "    lookup_url_kwarg = 'invoice_id'\n"
        "    serializer_class = InvoiceSerializer\n"
        "    @action(detail=True, methods=['get'])\n"
        "    @csrf_exempt\n"
        "    def export(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('api/invoices/', InvoiceViewSet.as_view({'get': 'export'}))]\n",
        "api.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["drf_object_access_context"] == {
        "detail_actions": ["export"],
        "lookup_field": ["public_id"],
        "lookup_url_kwarg": ["invoice_id"],
        "serializer_class": ["serializers.InvoiceSerializer"],
    }
    assert csrf.raw["django_object_access_context"]["object_lookup_methods"] == [
        "self.get_object"
    ]


def test_django_object_access_context_records_owner_scoped_queryset() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceView:\n"
        "    def get_queryset(self):\n"
        "        return Invoice.objects.filter(owner=self.request.user, "
        "account_id=self.request.account_id, tenant='sensitive-literal')\n"
        "    @csrf_exempt\n"
        "    def post(self, request, pk):\n"
        "        queryset = self.get_queryset()\n"
        "        return queryset.get(pk=pk)\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceView.as_view())]\n",
        "views.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["django_object_access_context"] == {
        "queryset_methods": ["filter"],
        "queryset_filter_fields": ["account_id", "owner", "tenant"],
        "object_lookup_methods": ["queryset.get"],
        "object_lookup_fields": ["pk"],
        "ownership_filter_fields": ["account_id", "owner", "tenant"],
        "ownership_filter_expressions": [
            "account_id=self.request.account_id",
            "owner=self.request.user",
        ],
    }


def test_django_object_access_ignores_unrelated_get_and_tracks_shortcuts() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.shortcuts import get_object_or_404 as fetch_or_404\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceView:\n"
        "    @csrf_exempt\n"
        "    def post(self, request, slug):\n"
        "        label = request.POST.get('label')\n"
        "        payload = {'slug': slug}\n"
        "        payload.get('slug')\n"
        "        Invoice.objects.get(slug=slug)\n"
        "        return fetch_or_404(Invoice, slug=slug)\n"
        "urlpatterns = [path('invoices/<slug:slug>/', InvoiceView.as_view())]\n",
        "views.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["django_object_access_context"] == {
        "object_lookup_methods": [
            "Invoice.objects.get",
            "django.shortcuts.get_object_or_404",
        ],
        "object_lookup_fields": ["slug"],
    }


def test_django_object_access_records_identifier_and_filter_field_context() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceView:\n"
        "    def get_queryset(self):\n"
        "        return Invoice.objects.filter(\n"
        "            owner=self.request.user, account_id=self.request.account_id\n"
        "        )\n"
        "    @csrf_exempt\n"
        "    def get(self, request, invoice_id):\n"
        "        return Invoice.objects.get(id=invoice_id)\n"
        "urlpatterns = [path('invoices/<int:invoice_id>/', InvoiceView.as_view())]\n",
        "views.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    context = csrf.raw["django_object_access_context"]
    assert context["object_lookup_fields"] == ["id"]
    assert context["queryset_filter_fields"] == ["account_id", "owner"]
    assert context["ownership_filter_fields"] == ["account_id", "owner"]


def test_django_object_access_keeps_queryset_and_lookup_methods_separate() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceView:\n"
        "    def get_queryset(self):\n"
        "        return Invoice.objects.filter(owner=self.request.user)\n"
        "    @csrf_exempt\n"
        "    def get(self, request, invoice_id):\n"
        "        return Invoice.objects.get(id=invoice_id)\n"
        "urlpatterns = [path('invoices/<int:invoice_id>/', InvoiceView.as_view())]\n",
        "views.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    methods = {
        item["method"]: item
        for item in csrf.raw["django_object_access_methods"]
    }
    assert methods["get_queryset"]["ownership_filter_expressions"] == [
        "owner=self.request.user"
    ]
    assert methods["get_queryset"]["returns_queryset"] is True
    assert methods["get"]["object_lookup_fields"] == ["id"]
    assert methods["get"]["object_lookup_expressions"] == ["id=invoice_id"]
    assert methods["get"]["matched_route_parameters"] == ["invoice_id"]
    assert "ownership_filter_fields" not in methods["get"]


def test_django_custom_get_object_records_queryset_source_and_permission_check() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceView:\n"
        "    def get_queryset(self):\n"
        "        return Invoice.objects.filter(owner=self.request.user)\n"
        "    def get_object(self):\n"
        "        queryset = self.get_queryset()\n"
        "        instance = queryset.get(pk=self.kwargs['pk'])\n"
        "        self.check_object_permissions(self.request, instance)\n"
        "        return instance\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceView.as_view())]\n",
        "views.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    methods = {
        item["method"]: item
        for item in csrf.raw["django_object_access_methods"]
    }
    assert methods["get_queryset"]["returns_queryset"] is True
    assert methods["get_object"]["queryset_sources"] == ["self.get_queryset"]
    assert methods["get_object"]["object_lookup_methods"] == ["queryset.get"]
    assert methods["get_object"]["object_lookup_fields"] == ["pk"]
    assert methods["get_object"]["permission_checks"] == [
        "self.check_object_permissions"
    ]
    assert "object_lookup_expressions" not in methods["get_object"]


def test_django_direct_lookup_maps_simple_value_to_route_parameter() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceView:\n"
        "    @csrf_exempt\n"
        "    def get(self, request, invoice_id):\n"
        "        return Invoice.objects.get(public_id=invoice_id)\n"
        "urlpatterns = [path('invoices/<slug:invoice_id>/', InvoiceView.as_view())]\n",
        "views.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    method = next(
        item for item in csrf.raw["django_object_access_methods"]
        if item["method"] == "get"
    )
    assert method["object_lookup_expressions"] == ["public_id=invoice_id"]
    assert method["matched_route_parameters"] == ["invoice_id"]


def test_drf_serializer_relation_fields_and_nested_serializer_are_recorded() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework import serializers\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class OwnerSerializer(serializers.ModelSerializer):\n"
        "    email = serializers.EmailField(read_only=True)\n"
        "class InvoiceSerializer(serializers.ModelSerializer):\n"
        "    owner = serializers.PrimaryKeyRelatedField(queryset=User.objects.all())\n"
        "    account = serializers.SlugRelatedField(slug_field='public_id', source='account')\n"
        "    owner_details = OwnerSerializer(read_only=True, source='owner')\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    serializer_class = InvoiceSerializer\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    serializer = csrf.raw["drf_serializer_context"][0]
    assert serializer["serializer"] == "InvoiceSerializer"
    fields = {field["field"]: field for field in serializer["fields"]}
    assert fields["owner"]["field_class"] == "PrimaryKeyRelatedField"
    assert fields["owner"]["relation_field"] is True
    assert fields["owner"]["queryset_declared"] is True
    assert fields["account"]["field_class"] == "SlugRelatedField"
    assert fields["account"]["slug_field"] == "public_id"
    assert fields["account"]["source"] == "account"
    assert fields["owner_details"]["nested_serializer"] == "OwnerSerializer"
    assert fields["owner_details"]["read_only"] is True


def test_drf_custom_object_permission_records_comparison_without_claiming_safety() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework import serializers\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class InvoiceSerializer(serializers.ModelSerializer):\n"
        "    owner = serializers.PrimaryKeyRelatedField(read_only=True)\n"
        "class IsInvoiceOwner:\n"
        "    def has_object_permission(self, request, view, obj):\n"
        "        return obj.owner_id == request.user.id\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    serializer_class = InvoiceSerializer\n"
        "    permission_classes = [IsInvoiceOwner]\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    permission = csrf.raw["drf_object_permission_context"][0]
    assert permission["permission_class"] == "IsInvoiceOwner"
    assert permission["has_object_permission"] is True
    assert "obj.owner_id == request.user.id" in permission["comparison_expressions"]
    assert csrf.raw["drf_object_access_context"]["serializer_class"] == [
        "InvoiceSerializer"
    ]


def test_drf_external_serializer_and_permission_remain_unresolved() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework.viewsets import ViewSet\n"
        "from app.serializers import ExternalInvoiceSerializer\n"
        "from app.permissions import ExternalInvoicePermission\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    serializer_class = ExternalInvoiceSerializer\n"
        "    permission_classes = [ExternalInvoicePermission]\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    assert csrf.raw["drf_serializer_context"] == [
        {
            "serializer": "app.serializers.ExternalInvoiceSerializer",
            "resolution": "external_or_unresolved",
        }
    ]
    assert csrf.raw["drf_object_permission_context"] == [
        {
            "permission_class": "app.permissions.ExternalInvoicePermission",
            "resolution": "external_or_unresolved",
        }
    ]


def test_drf_action_context_keeps_method_specific_overrides() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework.decorators import action\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class InvoiceSerializer: pass\n"
        "class InvoiceDetailSerializer: pass\n"
        "class IsInvoiceOwner: pass\n"
        "class IsInvoiceAuditor: pass\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    serializer_class = InvoiceSerializer\n"
        "    @action(detail=True, methods=['get'], permission_classes=[IsInvoiceOwner], "
        "serializer_class=InvoiceDetailSerializer, url_path='export-invoice')\n"
        "    @csrf_exempt\n"
        "    def export(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "    @action(detail=False, methods=['post'], permission_classes=[IsInvoiceAuditor], "
        "url_name='bulk-export')\n"
        "    def bulk_export(self, request):\n"
        "        return Response()\n"
        "urlpatterns = [path('invoices/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    csrf = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    actions = {
        item["action"]: item for item in csrf.raw["drf_action_context"]
    }
    assert actions["export"] == {
        "action": "export",
        "detail": True,
        "methods": ["get"],
        "permission_classes": ["IsInvoiceOwner"],
        "serializer_class": "InvoiceDetailSerializer",
        "url_path": "export-invoice",
    }
    assert actions["bulk_export"] == {
        "action": "bulk_export",
        "detail": False,
        "methods": ["post"],
        "permission_classes": ["IsInvoiceAuditor"],
        "url_name": "bulk-export",
    }
    assert csrf.raw["drf_object_access_context"]["detail_actions"] == ["export"]
    assert "IsInvoiceOwner" in csrf.raw["drf_security_context"][
        "action_permission_classes"
    ]
    assert "IsInvoiceAuditor" in csrf.raw["drf_security_context"][
        "action_permission_classes"
    ]
    serializer_names = {
        item["serializer"] for item in csrf.raw["drf_serializer_context"]
    }
    assert {"InvoiceSerializer", "InvoiceDetailSerializer"} <= serializer_names


def test_drf_access_chain_links_route_lookup_action_serializer_and_permissions() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework import serializers\n"
        "from rest_framework.decorators import action\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class InvoiceSerializer(serializers.ModelSerializer):\n"
        "    owner = serializers.PrimaryKeyRelatedField(queryset=User.objects.all())\n"
        "    display_owner = serializers.PrimaryKeyRelatedField(read_only=True)\n"
        "class IsInvoiceOwner:\n"
        "    def has_object_permission(self, request, view, obj):\n"
        "        return obj.owner_id == request.user.id\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    serializer_class = InvoiceSerializer\n"
        "    permission_classes = [IsInvoiceOwner]\n"
        "    @action(detail=True, methods=['patch'])\n"
        "    @csrf_exempt\n"
        "    def update_invoice(self, request, pk=None):\n"
        "        invoice = Invoice.objects.get(pk=pk)\n"
        "        return self.get_serializer(invoice).save()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    chain = next(
        item for item in finding.raw["drf_object_access_chain"]
        if item["method"] == "update_invoice"
    )
    assert chain["resolution"] == "static_context_linked"
    assert chain["matched_route_parameters"] == ["pk"]
    assert chain["action"]["methods"] == ["patch"]
    assert chain["serializer"]["resolution"] == "static_same_module"
    assert [field["field"] for field in chain["serializer"]["writable_relation_fields"]] == [
        "owner"
    ]
    assert [field["field"] for field in chain["serializer"]["relation_fields"]] == [
        "owner", "display_owner"
    ]
    assert chain["permissions"][0]["has_object_permission"] is True
    assert "no_local_object_permission_implementation_detected" not in chain[
        "coverage_gaps"
    ]


def test_drf_access_chain_does_not_treat_read_only_relation_as_writable() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework import serializers\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class InvoiceSerializer(serializers.ModelSerializer):\n"
        "    owner = serializers.PrimaryKeyRelatedField(read_only=True)\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    serializer_class = InvoiceSerializer\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    chain = next(
        item for item in finding.raw["drf_object_access_chain"]
        if item["method"] == "retrieve"
    )
    assert chain["serializer"]["relation_fields"][0]["field"] == "owner"
    assert chain["serializer"]["writable_relation_fields"] == []


def test_drf_access_chain_keeps_external_permission_unresolved() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework.viewsets import ViewSet\n"
        "from app.permissions import ExternalPermission\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    permission_classes = [ExternalPermission]\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    chain = next(
        item for item in finding.raw["drf_object_access_chain"]
        if item["method"] == "retrieve"
    )
    assert chain["permissions"][0]["resolution"] == "external_or_unresolved"
    assert "one_or_more_security_dependencies_unresolved" in chain["coverage_gaps"]


def test_drf_access_chain_reports_missing_object_permission_without_verdict() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class IsAuthenticatedOnly:\n"
        "    def has_permission(self, request, view):\n"
        "        return request.user.is_authenticated\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    permission_classes = [IsAuthenticatedOnly]\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        unrelated = Invoice.objects.filter(owner=request.user)\n"
        "        return Invoice.objects.get(pk=pk)\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    chain = next(
        item for item in finding.raw["drf_object_access_chain"]
        if item["method"] == "retrieve"
    )
    assert chain["resolution"] == "static_context_linked"
    assert chain["permissions"][0]["has_object_permission"] is False
    assert "declared_permission_has_no_local_object_permission_method" in chain[
        "coverage_gaps"
    ]
    assert "no_local_object_permission_implementation_detected" in chain[
        "coverage_gaps"
    ]
    assert "no_local_principal_to_owner_relation_detected" in chain[
        "coverage_gaps"
    ]
    assert "vulnerable" not in str(chain).lower()


def test_drf_access_chain_marks_lookup_without_route_binding_insufficient() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return Invoice.objects.get(public_id='fixed')\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    chain = next(
        item for item in finding.raw["drf_object_access_chain"]
        if item["method"] == "retrieve"
    )
    assert chain["resolution"] == "insufficient_evidence"
    assert "lookup_not_statically_linked_to_route_parameter" in chain["coverage_gaps"]


def test_django_queryset_alias_reassignment_chain_remains_traceable() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceView:\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        invoices = Invoice.objects.all()\n"
        "        invoices = invoices.filter(owner=request.user)\n"
        "        return invoices.get(pk=pk)\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceView.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    method = next(
        item for item in finding.raw["django_object_access_methods"]
        if item["method"] == "retrieve"
    )

    assert method["queryset_methods"] == ["filter"]
    assert method["queryset_filter_fields"] == ["owner"]
    assert method["object_lookup_fields"] == ["pk"]
    assert method["matched_route_parameters"] == ["pk"]


def test_django_queryset_alias_reassigned_to_non_queryset_is_not_trusted() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "class InvoiceView:\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        invoices = Invoice.objects.all()\n"
        "        invoices = request.user\n"
        "        return invoices.get(pk=pk)\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceView.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    methods = finding.raw.get("django_object_access_methods", [])

    assert not any(
        item.get("object_lookup_fields") == ["pk"]
        for item in methods
        if item["method"] == "retrieve"
    )



def test_drf_access_chain_links_principal_to_owner_serializer_field() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework import serializers\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class InvoiceSerializer(serializers.ModelSerializer):\n"
        "    owner = serializers.PrimaryKeyRelatedField(queryset=User.objects.all())\n"
        "class IsInvoiceOwner:\n"
        "    def has_object_permission(self, request, view, obj):\n"
        "        return obj.owner_id == request.user.id\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    serializer_class = InvoiceSerializer\n"
        "    permission_classes = [IsInvoiceOwner]\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    chain = next(
        item for item in finding.raw["drf_object_access_chain"]
        if item["method"] == "retrieve"
    )

    assert chain["principal_owner_relations"] == [
        {
            "permission_class": "IsInvoiceOwner",
            "object_path": "obj.owner_id",
            "object_field_path": "owner_id",
            "object_field": "owner",
            "principal_path": "request.user.id",
            "operator": "==",
            "serializer_field": "owner",
            "serializer_source": None,
            "serializer_resolution": "static_same_module",
        }
    ]
    assert not any(
        "object-level authorization" in item.title.casefold()
        for item in findings
    )
    assert "vulnerable" not in str(chain).casefold()


def test_drf_access_chain_does_not_infer_owner_relation_from_inequality() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class IsNotInvoiceOwner:\n"
        "    def has_object_permission(self, request, view, obj):\n"
        "        return obj.owner_id != request.user.id\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    permission_classes = [IsNotInvoiceOwner]\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    chain = next(
        item for item in finding.raw["drf_object_access_chain"]
        if item["method"] == "retrieve"
    )

    assert chain["principal_owner_relations"] == []



def test_drf_access_chain_ignores_non_ownership_principal_comparison() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class IsActiveMatch:\n"
        "    def has_object_permission(self, request, view, obj):\n"
        "        return obj.is_active == request.user.is_active\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    permission_classes = [IsActiveMatch]\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    chain = next(
        item for item in finding.raw["drf_object_access_chain"]
        if item["method"] == "retrieve"
    )

    assert chain["principal_owner_relations"] == []



def test_drf_access_chain_links_get_queryset_owner_filter_to_detail_action() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework import serializers\n"
        "from rest_framework.viewsets import GenericViewSet\n"
        "class InvoiceSerializer(serializers.ModelSerializer):\n"
        "    owner = serializers.PrimaryKeyRelatedField(queryset=User.objects.all())\n"
        "class IsAuthenticatedOnly:\n"
        "    def has_permission(self, request, view):\n"
        "        return request.user.is_authenticated\n"
        "class InvoiceViewSet(GenericViewSet):\n"
        "    serializer_class = InvoiceSerializer\n"
        "    permission_classes = [IsAuthenticatedOnly]\n"
        "    def get_queryset(self):\n"
        "        return Invoice.objects.filter(owner=self.request.user)\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    chain = next(
        item for item in finding.raw["drf_object_access_chain"]
        if item["method"] == "retrieve"
    )

    assert chain["matched_route_parameters"] == ["pk"]
    assert chain["lookup_binding"] == {
        "source": "drf_generic_get_object_default",
        "lookup_field": "pk",
        "lookup_url_kwarg": "",
        "route_parameter": "pk",
        "resolution": "static_framework_default",
    }
    assert chain["queryset_owner_relations"] == [
        {
            "method": "get_queryset",
            "object_field": "owner",
            "principal_path": "self.request.user",
            "filter_expression": "owner=self.request.user",
            "serializer_field": "owner",
            "serializer_source": None,
            "serializer_resolution": "static_same_module",
        }
    ]
    assert "vulnerable" not in str(chain).casefold()


def test_drf_access_chain_does_not_link_unused_get_queryset_owner_filter() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from rest_framework.viewsets import ViewSet\n"
        "class InvoiceViewSet(ViewSet):\n"
        "    def get_queryset(self):\n"
        "        return Invoice.objects.filter(owner=self.request.user)\n"
        "    def get_object(self):\n"
        "        return Invoice.objects.get(pk=self.kwargs['pk'])\n"
        "    @csrf_exempt\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    finding = next(item for item in findings if item.cwe_ids == ["CWE-352"])
    chain = next(
        item for item in finding.raw["drf_object_access_chain"]
        if item["method"] == "retrieve"
    )

    assert chain["queryset_owner_relations"] == []
    review = next(
        item for item in findings
        if "object-level authorization" in item.title.casefold()
    )
    assert review.cwe_ids == []
    assert review.raw["drf_object_access_chain"][0]["method"] == "get_object"



def test_drf_object_access_review_is_emitted_without_other_findings() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from rest_framework.viewsets import GenericViewSet\n"
        "class InvoiceViewSet(GenericViewSet):\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )

    assert len(findings) == 1
    review = findings[0]
    assert review.title == "DRF object-access ownership review required"
    assert review.cwe_ids == []
    assert review.raw["confidence"] == "low"
    chain = review.raw["drf_object_access_chain"][0]
    assert chain["resolution"] == "static_context_linked"
    assert chain["matched_route_parameters"] == ["pk"]
    assert chain["lookup_binding"]["resolution"] == "static_framework_default"
    assert "no_local_principal_to_owner_relation_detected" in chain["coverage_gaps"]


def test_drf_object_access_review_is_not_emitted_when_owner_queryset_is_scoped() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from rest_framework.viewsets import GenericViewSet\n"
        "class InvoiceViewSet(GenericViewSet):\n"
        "    def get_queryset(self):\n"
        "        return Invoice.objects.filter(owner=self.request.user)\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )

    assert findings == []
