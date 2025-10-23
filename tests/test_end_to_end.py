"""End-to-end integration tests for the SBOM Security Agent."""

import pytest
import asyncio
import json
from unittest.mock import Mock, patch, AsyncMock
from datetime import datetime

from src.sbom_agent.dependency_analyzer import DependencyAnalyzer
from src.sbom_agent.sbom_generator import SBOMGenerator
from src.sbom_agent.vulnerability import VulnerabilityScanner
from src.sbom_agent.reporting import ExecutiveSummaryGenerator, SecurityReportGenerator, ExportManager
from src.sbom_agent.models import (
    PackageManager, SBOMFormat, SeverityLevel, 
    Dependency, RepositoryAnalysis, SecurityAnalysisResult
)
from src.sbom_agent.streaming import StreamingQueue
from src.sbom_agent.auth import auth_manager


class TestCompleteAnalysisWorkflow:
    """Test the complete analysis workflow from repository URL to final reports."""
    
    @pytest.mark.asyncio
    async def test_full_repository_analysis_workflow(self):
        """Test the complete workflow: Repository → Dependencies → SBOM → Vulnerabilities → Reports."""
        
        # Step 1: Mock GitHub repository access
        analyzer = DependencyAnalyzer()
        
        with patch.object(analyzer.github_client, 'validate_repository_access') as mock_validate:
            mock_validate.return_value = True
            
            with patch.object(analyzer.github_client, 'find_dependency_files') as mock_find_files:
                mock_find_files.return_value = {
                    "npm": ["package.json"],
                    "pip": ["requirements.txt"]
                }
                
                with patch.object(analyzer.github_client, 'get_file_content') as mock_get_content:
                    # Mock package.json content
                    mock_get_content.side_effect = [
                        json.dumps({
                            "name": "test-project",
                            "version": "1.0.0",
                            "dependencies": {
                                "lodash": "4.17.20",
                                "express": "4.17.0"
                            }
                        }),
                        # Mock requirements.txt content
                        "django==3.1.0\nrequests==2.25.0"
                    ]
                    
                    # Step 1: Analyze repository
                    analysis = await analyzer.analyze_repository(
                        "https://github.com/test/vulnerable-repo",
                        "main"
                    )
                    
                    assert analysis.analysis_status == "completed"
                    assert len(analysis.dependencies) == 4
                    assert PackageManager.NPM in analysis.package_managers
                    assert PackageManager.PIP in analysis.package_managers
        
        # Step 2: Generate SBOM reports
        sbom_generator = SBOMGenerator()
        
        sbom_results = await sbom_generator.generate_both_formats(analysis)
        
        assert "spdx" in sbom_results
        assert "cyclonedx" in sbom_results
        assert sbom_results["spdx"]["format"] == "SPDX"
        assert sbom_results["cyclonedx"]["format"] == "CycloneDX"
        
        # Step 3: Scan for vulnerabilities
        scanner = VulnerabilityScanner()
        
        with patch.object(scanner.osv_client, 'query_vulnerabilities') as mock_osv:
            with patch.object(scanner.github_client, 'query_vulnerabilities') as mock_github:
                # Mock vulnerability responses
                mock_osv.side_effect = [
                    [Mock(cve_id="CVE-2020-8203", advisory_id="OSV-1", severity=SeverityLevel.HIGH, summary="Lodash vulnerability")],
                    [Mock(cve_id="CVE-2022-24999", advisory_id="OSV-2", severity=SeverityLevel.MEDIUM, summary="Express vulnerability")],
                    [Mock(cve_id="CVE-2021-44420", advisory_id="OSV-3", severity=SeverityLevel.CRITICAL, summary="Django vulnerability")],
                    []  # No vulnerabilities for requests
                ]
                
                mock_github.side_effect = [[], [], [], []]  # No GitHub advisories
                
                security_result = await scanner.scan_vulnerabilities(analysis)
                
                assert security_result.total_vulnerabilities == 3
                assert security_result.critical_count == 1
                assert security_result.high_count == 1
                assert security_result.medium_count == 1
        
        # Step 4: Generate executive summary
        exec_generator = ExecutiveSummaryGenerator()
        executive_summary = await exec_generator.generate_summary(security_result)
        
        assert executive_summary.total_dependencies == 4
        assert executive_summary.total_vulnerabilities == 3
        assert executive_summary.risk_score > 0
        assert len(executive_summary.top_recommendations) > 0
        
        # Step 5: Generate detailed security report
        report_generator = SecurityReportGenerator()
        detailed_report = await report_generator.generate_detailed_report(security_result)
        
        assert detailed_report["summary"]["total_vulnerabilities"] == 3
        assert len(detailed_report["vulnerabilities"]["critical"]) == 1
        assert len(detailed_report["vulnerabilities"]["high"]) == 1
        assert len(detailed_report["vulnerabilities"]["medium"]) == 1
        
        # Step 6: Export reports in multiple formats
        export_manager = ExportManager()
        
        # Test JSON export
        json_export = await export_manager.export_report(detailed_report, "json", "security_analysis")
        assert json_export["format"] == "json"
        assert json_export["mime_type"] == "application/json"
        
        # Test CSV export
        csv_export = await export_manager.export_report(detailed_report, "csv", "security_analysis")
        assert csv_export["format"] == "csv"
        assert csv_export["mime_type"] == "text/csv"
        
        # Test HTML export
        html_export = await export_manager.export_report(detailed_report, "html", "security_analysis")
        assert html_export["format"] == "html"
        assert html_export["mime_type"] == "text/html"
        
        print("✅ Complete analysis workflow test passed!")


class TestAuthenticationFlows:
    """Test authentication flows and error handling."""
    
    @pytest.mark.asyncio
    async def test_authentication_required_flow(self):
        """Test the flow when GitHub authentication is required."""
        
        # Mock unauthenticated state
        with patch.object(auth_manager, 'is_authenticated') as mock_auth:
            mock_auth.return_value = False
            
            analyzer = DependencyAnalyzer()
            
            with patch.object(analyzer.github_client, 'validate_repository_access') as mock_validate:
                mock_validate.side_effect = Exception("Authentication required")
                
                # This should handle the authentication error gracefully
                analysis = await analyzer.analyze_repository(
                    "https://github.com/private/repo",
                    "main"
                )
                
                assert analysis.analysis_status == "failed"
                assert any("Authentication" in error for error in analysis.error_messages)
    
    @pytest.mark.asyncio
    async def test_authentication_success_flow(self):
        """Test successful authentication and subsequent analysis."""
        
        # Mock authenticated state
        with patch.object(auth_manager, 'is_authenticated') as mock_auth:
            mock_auth.return_value = True
            
            analyzer = DependencyAnalyzer()
            
            with patch.object(analyzer.github_client, 'validate_repository_access') as mock_validate:
                mock_validate.return_value = True
                
                with patch.object(analyzer.github_client, 'find_dependency_files') as mock_find:
                    mock_find.return_value = {"npm": ["package.json"]}
                    
                    with patch.object(analyzer.github_client, 'get_file_content') as mock_content:
                        mock_content.return_value = '{"dependencies": {"lodash": "4.17.21"}}'
                        
                        analysis = await analyzer.analyze_repository(
                            "https://github.com/private/repo",
                            "main"
                        )
                        
                        assert analysis.analysis_status == "completed"
                        assert len(analysis.dependencies) == 1


class TestStreamingAndProgressUpdates:
    """Test streaming functionality and progress updates."""
    
    @pytest.mark.asyncio
    async def test_streaming_progress_updates(self):
        """Test that progress updates are properly streamed during analysis."""
        
        queue = StreamingQueue()
        messages = []
        
        # Collect streaming messages
        async def collect_messages():
            async for message in queue.stream():
                messages.append(message)
        
        # Start message collection task
        collect_task = asyncio.create_task(collect_messages())
        
        # Run analysis with streaming
        analyzer = DependencyAnalyzer()
        
        with patch.object(analyzer.github_client, 'validate_repository_access') as mock_validate:
            mock_validate.return_value = True
            
            with patch.object(analyzer.github_client, 'find_dependency_files') as mock_find:
                mock_find.return_value = {"npm": ["package.json"]}
                
                with patch.object(analyzer.github_client, 'get_file_content') as mock_content:
                    mock_content.return_value = '{"dependencies": {"lodash": "4.17.21"}}'
                    
                    # Run analysis with queue
                    analysis = await analyzer.analyze_repository(
                        "https://github.com/test/repo",
                        "main",
                        queue
                    )
                    
                    # Finish the queue
                    await queue.finish()
        
        # Wait for message collection to complete
        await collect_task
        
        # Verify progress messages were sent
        assert len(messages) > 0
        assert any("Validating repository access" in str(msg) for msg in messages)
        assert any("Finding dependency files" in str(msg) for msg in messages)


class TestErrorHandlingAndRecovery:
    """Test error handling and recovery scenarios."""
    
    @pytest.mark.asyncio
    async def test_repository_not_found_error(self):
        """Test handling of repository not found errors."""
        
        analyzer = DependencyAnalyzer()
        
        with patch.object(analyzer.github_client, 'validate_repository_access') as mock_validate:
            mock_validate.return_value = False
            
            analysis = await analyzer.analyze_repository(
                "https://github.com/nonexistent/repo",
                "main"
            )
            
            assert analysis.analysis_status == "failed"
            assert any("Cannot access repository" in error for error in analysis.error_messages)
    
    @pytest.mark.asyncio
    async def test_malformed_dependency_file_error(self):
        """Test handling of malformed dependency files."""
        
        analyzer = DependencyAnalyzer()
        
        with patch.object(analyzer.github_client, 'validate_repository_access') as mock_validate:
            mock_validate.return_value = True
            
            with patch.object(analyzer.github_client, 'find_dependency_files') as mock_find:
                mock_find.return_value = {"npm": ["package.json"]}
                
                with patch.object(analyzer.github_client, 'get_file_content') as mock_content:
                    mock_content.return_value = '{ invalid json'
                    
                    analysis = await analyzer.analyze_repository(
                        "https://github.com/test/repo",
                        "main"
                    )
                    
                    # Should complete but with errors
                    assert analysis.analysis_status == "completed"
                    assert len(analysis.dependencies) == 0  # No dependencies parsed due to error
    
    @pytest.mark.asyncio
    async def test_vulnerability_api_failure_recovery(self):
        """Test recovery when vulnerability APIs fail."""
        
        # Create a simple analysis
        analysis = RepositoryAnalysis(
            repository_url="https://github.com/test/repo",
            branch="main",
            scan_timestamp=datetime.utcnow(),
            dependencies=[
                Dependency(
                    name="test-package",
                    version="1.0.0",
                    package_manager=PackageManager.NPM,
                    file_path="package.json"
                )
            ],
            analysis_status="completed"
        )
        
        scanner = VulnerabilityScanner()
        
        # Mock OSV to fail, GitHub to succeed
        with patch.object(scanner.osv_client, 'query_vulnerabilities') as mock_osv:
            mock_osv.side_effect = Exception("OSV API unavailable")
            
            with patch.object(scanner.github_client, 'query_vulnerabilities') as mock_github:
                mock_github.return_value = [
                    Mock(cve_id="CVE-2023-1", advisory_id="GHSA-1", severity=SeverityLevel.MEDIUM, summary="Test vuln")
                ]
                
                result = await scanner.scan_vulnerabilities(analysis)
                
                # Should still return results from GitHub
                assert result.total_vulnerabilities == 1
                assert result.medium_count == 1


class TestMultiLanguageSupport:
    """Test support for multiple programming languages and package managers."""
    
    @pytest.mark.asyncio
    async def test_multi_language_repository_analysis(self):
        """Test analysis of a repository with multiple programming languages."""
        
        analyzer = DependencyAnalyzer()
        
        with patch.object(analyzer.github_client, 'validate_repository_access') as mock_validate:
            mock_validate.return_value = True
            
            with patch.object(analyzer.github_client, 'find_dependency_files') as mock_find:
                # Mock finding files for multiple package managers
                mock_find.return_value = {
                    "npm": ["package.json"],
                    "pip": ["requirements.txt"],
                    "maven": ["pom.xml"],
                    "cargo": ["Cargo.toml"],
                    "go": ["go.mod"]
                }
                
                with patch.object(analyzer.github_client, 'get_file_content') as mock_content:
                    mock_content.side_effect = [
                        # package.json
                        '{"dependencies": {"lodash": "4.17.21"}}',
                        # requirements.txt
                        "django==4.1.0",
                        # pom.xml
                        '''<?xml version="1.0"?>
                        <project>
                            <dependencies>
                                <dependency>
                                    <groupId>org.springframework</groupId>
                                    <artifactId>spring-core</artifactId>
                                    <version>5.3.21</version>
                                </dependency>
                            </dependencies>
                        </project>''',
                        # Cargo.toml
                        '''[dependencies]
                        serde = "1.0"''',
                        # go.mod
                        '''module example.com/test
                        require github.com/gin-gonic/gin v1.8.1'''
                    ]
                    
                    analysis = await analyzer.analyze_repository(
                        "https://github.com/test/polyglot-repo",
                        "main"
                    )
                    
                    assert analysis.analysis_status == "completed"
                    assert len(analysis.dependencies) == 5
                    assert len(analysis.package_managers) == 5
                    
                    # Verify each package manager is represented
                    package_managers = [pm.value for pm in analysis.package_managers]
                    assert "npm" in package_managers
                    assert "pip" in package_managers
                    assert "maven" in package_managers
                    assert "cargo" in package_managers
                    assert "go" in package_managers


class TestSBOMComplianceAndValidation:
    """Test SBOM generation compliance with industry standards."""
    
    @pytest.mark.asyncio
    async def test_spdx_compliance_validation(self):
        """Test that generated SPDX documents are compliant."""
        
        # Create test analysis
        analysis = RepositoryAnalysis(
            repository_url="https://github.com/test/repo",
            branch="main",
            scan_timestamp=datetime.utcnow(),
            dependencies=[
                Dependency(
                    name="lodash",
                    version="4.17.21",
                    package_manager=PackageManager.NPM,
                    file_path="package.json",
                    license="MIT"
                )
            ],
            analysis_status="completed"
        )
        
        generator = SBOMGenerator()
        result = await generator.generate_sbom(analysis, SBOMFormat.SPDX)
        
        # Parse the generated SPDX document
        spdx_doc = json.loads(result["document"])
        
        # Validate SPDX compliance
        assert spdx_doc["spdxVersion"] == "SPDX-2.3"
        assert spdx_doc["dataLicense"] == "CC0-1.0"
        assert "SPDXID" in spdx_doc
        assert "name" in spdx_doc
        assert "documentNamespace" in spdx_doc
        assert "creationInfo" in spdx_doc
        assert "packages" in spdx_doc
        
        # Validate package information
        packages = spdx_doc["packages"]
        assert len(packages) >= 1  # At least the dependency package
        
        lodash_package = next(p for p in packages if p["name"] == "lodash")
        assert lodash_package["versionInfo"] == "4.17.21"
        assert lodash_package["licenseConcluded"] == "MIT"
    
    @pytest.mark.asyncio
    async def test_cyclonedx_compliance_validation(self):
        """Test that generated CycloneDX documents are compliant."""
        
        analysis = RepositoryAnalysis(
            repository_url="https://github.com/test/repo",
            branch="main",
            scan_timestamp=datetime.utcnow(),
            dependencies=[
                Dependency(
                    name="express",
                    version="4.18.2",
                    package_manager=PackageManager.NPM,
                    file_path="package.json"
                )
            ],
            analysis_status="completed"
        )
        
        generator = SBOMGenerator()
        result = await generator.generate_sbom(analysis, SBOMFormat.CYCLONE_DX)
        
        # Parse the generated CycloneDX document
        cyclonedx_doc = json.loads(result["document"])
        
        # Validate CycloneDX compliance
        assert cyclonedx_doc["bomFormat"] == "CycloneDX"
        assert cyclonedx_doc["specVersion"] == "1.4"
        assert "serialNumber" in cyclonedx_doc
        assert cyclonedx_doc["version"] == 1
        assert "metadata" in cyclonedx_doc
        assert "components" in cyclonedx_doc
        
        # Validate component information
        components = cyclonedx_doc["components"]
        assert len(components) >= 1
        
        express_component = next(c for c in components if c["name"] == "express")
        assert express_component["version"] == "4.18.2"
        assert express_component["type"] == "library"
        assert "purl" in express_component


class TestPerformanceAndScalability:
    """Test performance with large repositories and many dependencies."""
    
    @pytest.mark.asyncio
    async def test_large_repository_analysis(self):
        """Test analysis of a repository with many dependencies."""
        
        # Create a large number of mock dependencies
        large_dependency_list = []
        for i in range(100):
            large_dependency_list.append(
                Dependency(
                    name=f"package-{i}",
                    version=f"1.{i}.0",
                    package_manager=PackageManager.NPM,
                    file_path="package.json"
                )
            )
        
        analysis = RepositoryAnalysis(
            repository_url="https://github.com/test/large-repo",
            branch="main",
            scan_timestamp=datetime.utcnow(),
            dependencies=large_dependency_list,
            analysis_status="completed"
        )
        
        # Test SBOM generation with large dataset
        generator = SBOMGenerator()
        
        start_time = datetime.utcnow()
        result = await generator.generate_sbom(analysis, SBOMFormat.SPDX)
        end_time = datetime.utcnow()
        
        # Should complete in reasonable time (less than 30 seconds)
        duration = (end_time - start_time).total_seconds()
        assert duration < 30
        
        # Verify all dependencies are included
        spdx_doc = json.loads(result["document"])
        assert len(spdx_doc["packages"]) >= 100  # At least our dependencies


class TestComplianceReporting:
    """Test compliance reporting features."""
    
    @pytest.mark.asyncio
    async def test_compliance_assessment_generation(self):
        """Test generation of compliance assessment reports."""
        
        # Create analysis with various vulnerability severities
        analysis = RepositoryAnalysis(
            repository_url="https://github.com/test/repo",
            branch="main",
            scan_timestamp=datetime.utcnow(),
            dependencies=[
                Dependency(name="dep1", version="1.0", package_manager=PackageManager.NPM, file_path="package.json")
            ],
            analysis_status="completed"
        )
        
        security_result = SecurityAnalysisResult(
            repository_analysis=analysis,
            vulnerabilities=[
                Mock(severity=SeverityLevel.CRITICAL, cve_id="CVE-2023-1", advisory_id="GHSA-1", summary="Critical issue"),
                Mock(severity=SeverityLevel.HIGH, cve_id="CVE-2023-2", advisory_id="GHSA-2", summary="High issue")
            ]
        )
        
        exec_generator = ExecutiveSummaryGenerator()
        summary = await exec_generator.generate_summary(security_result)
        
        # Verify compliance assessment
        compliance = summary.compliance_status
        assert "overall_status" in compliance
        assert "standards_checked" in compliance
        assert "NIST" in compliance["standards_checked"]
        assert "OWASP" in compliance["standards_checked"]
        
        # With critical vulnerabilities, should not be compliant
        assert compliance["overall_status"] in ["non_compliant", "needs_attention"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])