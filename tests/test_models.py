"""Unit tests for data models."""

import pytest
from datetime import datetime

from src.sbom_agent.models import (
    Dependency, PackageManager, Vulnerability, SeverityLevel,
    RepositoryAnalysis, SecurityAnalysisResult, ExecutiveSummary,
    Package, Relationship, SBOMReport, SBOMFormat, CreationInfo
)


class TestDependency:
    """Test cases for Dependency model."""
    
    def test_dependency_creation(self):
        """Test creating a valid dependency."""
        dep = Dependency(
            name="lodash",
            version="4.17.21",
            package_manager=PackageManager.NPM,
            file_path="package.json"
        )
        
        assert dep.name == "lodash"
        assert dep.version == "4.17.21"
        assert dep.package_manager == PackageManager.NPM
        assert dep.file_path == "package.json"
        assert dep.dependencies == []
    
    def test_dependency_validation_empty_name(self):
        """Test dependency validation with empty name."""
        with pytest.raises(ValueError, match="Dependency name cannot be empty"):
            Dependency(
                name="",
                version="1.0.0",
                package_manager=PackageManager.NPM,
                file_path="package.json"
            )
    
    def test_dependency_validation_empty_version(self):
        """Test dependency validation with empty version."""
        with pytest.raises(ValueError, match="Dependency version cannot be empty"):
            Dependency(
                name="test-package",
                version="",
                package_manager=PackageManager.NPM,
                file_path="package.json"
            )
    
    def test_dependency_with_nested_dependencies(self):
        """Test dependency with nested dependencies."""
        child_dep = Dependency(
            name="child-package",
            version="1.0.0",
            package_manager=PackageManager.NPM,
            file_path="package.json"
        )
        
        parent_dep = Dependency(
            name="parent-package",
            version="2.0.0",
            package_manager=PackageManager.NPM,
            file_path="package.json",
            dependencies=[child_dep]
        )
        
        assert len(parent_dep.dependencies) == 1
        assert parent_dep.dependencies[0].name == "child-package"


class TestVulnerability:
    """Test cases for Vulnerability model."""
    
    def test_vulnerability_creation(self):
        """Test creating a valid vulnerability."""
        vuln = Vulnerability(
            cve_id="CVE-2023-12345",
            advisory_id="GHSA-test-12345",
            severity=SeverityLevel.HIGH,
            summary="Test vulnerability"
        )
        
        assert vuln.cve_id == "CVE-2023-12345"
        assert vuln.advisory_id == "GHSA-test-12345"
        assert vuln.severity == SeverityLevel.HIGH
        assert vuln.summary == "Test vulnerability"
    
    def test_vulnerability_validation_empty_advisory_id(self):
        """Test vulnerability validation with empty advisory ID."""
        with pytest.raises(ValueError, match="Advisory ID cannot be empty"):
            Vulnerability(
                cve_id="CVE-2023-12345",
                advisory_id="",
                severity=SeverityLevel.HIGH,
                summary="Test vulnerability"
            )
    
    def test_vulnerability_validation_empty_summary(self):
        """Test vulnerability validation with empty summary."""
        with pytest.raises(ValueError, match="Vulnerability summary cannot be empty"):
            Vulnerability(
                cve_id="CVE-2023-12345",
                advisory_id="GHSA-test-12345",
                severity=SeverityLevel.HIGH,
                summary=""
            )
    
    def test_vulnerability_without_cve_id(self):
        """Test vulnerability without CVE ID (should be allowed)."""
        vuln = Vulnerability(
            cve_id=None,
            advisory_id="GHSA-test-12345",
            severity=SeverityLevel.MEDIUM,
            summary="Test vulnerability without CVE"
        )
        
        assert vuln.cve_id is None
        assert vuln.advisory_id == "GHSA-test-12345"


class TestRepositoryAnalysis:
    """Test cases for RepositoryAnalysis model."""
    
    def test_repository_analysis_creation(self):
        """Test creating a repository analysis."""
        deps = [
            Dependency("lodash", "4.17.21", PackageManager.NPM, "package.json"),
            Dependency("requests", "2.28.1", PackageManager.PIP, "requirements.txt")
        ]
        
        analysis = RepositoryAnalysis(
            repository_url="https://github.com/test/repo",
            branch="main",
            scan_timestamp=datetime.utcnow(),
            dependencies=deps
        )
        
        assert analysis.repository_url == "https://github.com/test/repo"
        assert analysis.branch == "main"
        assert len(analysis.dependencies) == 2
        assert analysis.total_dependencies == 2
        assert PackageManager.NPM in analysis.package_managers
        assert PackageManager.PIP in analysis.package_managers
    
    def test_repository_analysis_computed_fields(self):
        """Test computed fields in repository analysis."""
        deps = [
            Dependency("pkg1", "1.0", PackageManager.NPM, "package.json"),
            Dependency("pkg2", "2.0", PackageManager.NPM, "package.json"),
            Dependency("pkg3", "3.0", PackageManager.PIP, "requirements.txt")
        ]
        
        analysis = RepositoryAnalysis(
            repository_url="https://github.com/test/repo",
            branch="main",
            scan_timestamp=datetime.utcnow(),
            dependencies=deps
        )
        
        # Should automatically compute total_dependencies and package_managers
        assert analysis.total_dependencies == 3
        assert len(analysis.package_managers) == 2
        assert PackageManager.NPM in analysis.package_managers
        assert PackageManager.PIP in analysis.package_managers


class TestSecurityAnalysisResult:
    """Test cases for SecurityAnalysisResult model."""
    
    def test_security_analysis_result_creation(self):
        """Test creating a security analysis result."""
        analysis = RepositoryAnalysis(
            repository_url="https://github.com/test/repo",
            branch="main",
            scan_timestamp=datetime.utcnow(),
            dependencies=[],
            analysis_status="completed"
        )
        
        vulnerabilities = [
            Vulnerability(None, "GHSA-1", SeverityLevel.CRITICAL, "Critical vuln"),
            Vulnerability(None, "GHSA-2", SeverityLevel.HIGH, "High vuln"),
            Vulnerability(None, "GHSA-3", SeverityLevel.MEDIUM, "Medium vuln"),
            Vulnerability(None, "GHSA-4", SeverityLevel.LOW, "Low vuln")
        ]
        
        result = SecurityAnalysisResult(
            repository_analysis=analysis,
            vulnerabilities=vulnerabilities
        )
        
        assert result.total_vulnerabilities == 4
        assert result.critical_count == 1
        assert result.high_count == 1
        assert result.medium_count == 1
        assert result.low_count == 1
        assert result.risk_score == 22.0  # 1*10 + 1*7 + 1*4 + 1*1
    
    def test_security_analysis_result_empty_vulnerabilities(self):
        """Test security analysis result with no vulnerabilities."""
        analysis = RepositoryAnalysis(
            repository_url="https://github.com/test/repo",
            branch="main",
            scan_timestamp=datetime.utcnow(),
            dependencies=[],
            analysis_status="completed"
        )
        
        result = SecurityAnalysisResult(
            repository_analysis=analysis,
            vulnerabilities=[]
        )
        
        assert result.total_vulnerabilities == 0
        assert result.critical_count == 0
        assert result.high_count == 0
        assert result.medium_count == 0
        assert result.low_count == 0
        assert result.risk_score == 0.0


class TestExecutiveSummary:
    """Test cases for ExecutiveSummary model."""
    
    def test_executive_summary_creation(self):
        """Test creating an executive summary."""
        summary = ExecutiveSummary(
            repository_url="https://github.com/test/repo",
            scan_date=datetime.utcnow(),
            total_dependencies=50,
            total_vulnerabilities=10,
            risk_score=25.5
        )
        
        assert summary.repository_url == "https://github.com/test/repo"
        assert summary.total_dependencies == 50
        assert summary.total_vulnerabilities == 10
        assert summary.risk_score == 25.5
        
        # Should have default values
        assert "critical" in summary.severity_breakdown
        assert "overall_status" in summary.compliance_status
    
    def test_executive_summary_default_values(self):
        """Test executive summary default values."""
        summary = ExecutiveSummary(
            repository_url="https://github.com/test/repo",
            scan_date=datetime.utcnow(),
            total_dependencies=10,
            total_vulnerabilities=5,
            risk_score=15.0
        )
        
        # Check default severity breakdown
        expected_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        assert summary.severity_breakdown == expected_breakdown
        
        # Check default compliance status
        assert summary.compliance_status["overall_status"] == "needs_review"
        assert "NIST" in summary.compliance_status["standards_checked"]


class TestSBOMModels:
    """Test cases for SBOM-related models."""
    
    def test_package_creation(self):
        """Test creating a Package."""
        package = Package(
            name="lodash",
            version="4.17.21",
            spdx_id="SPDXRef-Package-lodash-4.17.21"
        )
        
        assert package.name == "lodash"
        assert package.version == "4.17.21"
        assert package.spdx_id == "SPDXRef-Package-lodash-4.17.21"
    
    def test_package_spdx_id_generation(self):
        """Test automatic SPDX ID generation."""
        package = Package(
            name="@types/node",
            version="18.0.0",
            spdx_id=""  # Empty, should be auto-generated
        )
        
        # Should generate a valid SPDX ID
        assert package.spdx_id.startswith("SPDXRef-Package-")
        assert "types-node" in package.spdx_id
        assert "18.0.0" in package.spdx_id
    
    def test_relationship_creation(self):
        """Test creating a Relationship."""
        rel = Relationship(
            spdx_element_id="SPDXRef-DOCUMENT",
            relationship_type="DEPENDS_ON",
            related_spdx_element="SPDXRef-Package-lodash"
        )
        
        assert rel.spdx_element_id == "SPDXRef-DOCUMENT"
        assert rel.relationship_type == "DEPENDS_ON"
        assert rel.related_spdx_element == "SPDXRef-Package-lodash"
    
    def test_creation_info_default_timestamp(self):
        """Test CreationInfo with default timestamp."""
        creation_info = CreationInfo(created=datetime.utcnow())
        
        assert creation_info.created is not None
        assert "Tool: SBOM Security Agent" in creation_info.creators
    
    def test_sbom_report_creation(self):
        """Test creating an SBOM report."""
        creation_info = CreationInfo(created=datetime.utcnow())
        
        report = SBOMReport(
            format=SBOMFormat.SPDX,
            version="SPDX-2.3",
            creation_info=creation_info
        )
        
        assert report.format == SBOMFormat.SPDX
        assert report.version == "SPDX-2.3"
        assert report.document_namespace.startswith("https://sbom-agent.example.com/")
    
    def test_sbom_report_namespace_generation(self):
        """Test automatic namespace generation."""
        creation_info = CreationInfo(created=datetime.utcnow())
        
        report = SBOMReport(
            format=SBOMFormat.CYCLONE_DX,
            version="1.4",
            creation_info=creation_info,
            document_namespace=""  # Empty, should be auto-generated
        )
        
        # Should generate a namespace with timestamp
        assert report.document_namespace.startswith("https://sbom-agent.example.com/")
        assert len(report.document_namespace) > 40  # Should include timestamp


class TestEnumValues:
    """Test enum values and validation."""
    
    def test_package_manager_enum_values(self):
        """Test PackageManager enum values."""
        assert PackageManager.NPM.value == "npm"
        assert PackageManager.PIP.value == "pip"
        assert PackageManager.MAVEN.value == "maven"
        assert PackageManager.GRADLE.value == "gradle"
        assert PackageManager.CARGO.value == "cargo"
        assert PackageManager.GO_MOD.value == "go"
        assert PackageManager.COMPOSER.value == "composer"
        assert PackageManager.NUGET.value == "nuget"
    
    def test_severity_level_enum_values(self):
        """Test SeverityLevel enum values."""
        assert SeverityLevel.CRITICAL.value == "CRITICAL"
        assert SeverityLevel.HIGH.value == "HIGH"
        assert SeverityLevel.MEDIUM.value == "MEDIUM"
        assert SeverityLevel.LOW.value == "LOW"
        assert SeverityLevel.UNKNOWN.value == "UNKNOWN"
    
    def test_sbom_format_enum_values(self):
        """Test SBOMFormat enum values."""
        assert SBOMFormat.SPDX.value == "SPDX"
        assert SBOMFormat.CYCLONE_DX.value == "CycloneDX"


if __name__ == "__main__":
    pytest.main([__file__])