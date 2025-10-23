"""Pytest configuration and fixtures for SBOM Security Agent tests."""

import pytest
import asyncio
from unittest.mock import Mock, patch
from datetime import datetime

from src.sbom_agent.models import (
    Dependency, PackageManager, RepositoryAnalysis, 
    Vulnerability, SeverityLevel, SecurityAnalysisResult
)


@pytest.fixture
def event_loop():
    """Create an instance of the default event loop for the test session."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def sample_npm_dependency():
    """Create a sample NPM dependency for testing."""
    return Dependency(
        name="lodash",
        version="4.17.21",
        package_manager=PackageManager.NPM,
        file_path="package.json",
        license="MIT",
        description="A modern JavaScript utility library"
    )


@pytest.fixture
def sample_python_dependency():
    """Create a sample Python dependency for testing."""
    return Dependency(
        name="requests",
        version="2.28.1",
        package_manager=PackageManager.PIP,
        file_path="requirements.txt",
        license="Apache-2.0",
        description="Python HTTP for Humans"
    )


@pytest.fixture
def sample_repository_analysis(sample_npm_dependency, sample_python_dependency):
    """Create a sample repository analysis for testing."""
    return RepositoryAnalysis(
        repository_url="https://github.com/test/sample-repo",
        branch="main",
        scan_timestamp=datetime.utcnow(),
        dependencies=[sample_npm_dependency, sample_python_dependency],
        analysis_status="completed"
    )


@pytest.fixture
def sample_vulnerability():
    """Create a sample vulnerability for testing."""
    return Vulnerability(
        cve_id="CVE-2023-12345",
        advisory_id="GHSA-test-12345",
        severity=SeverityLevel.HIGH,
        summary="Test vulnerability for unit testing",
        affected_versions=["< 1.0.0"],
        fixed_versions=["1.0.0"],
        references=["https://example.com/advisory"],
        published_date=datetime.utcnow()
    )


@pytest.fixture
def sample_security_result(sample_repository_analysis, sample_vulnerability):
    """Create a sample security analysis result for testing."""
    return SecurityAnalysisResult(
        repository_analysis=sample_repository_analysis,
        vulnerabilities=[sample_vulnerability]
    )


@pytest.fixture
def mock_github_client():
    """Create a mock GitHub client for testing."""
    client = Mock()
    client.validate_repository_access = Mock(return_value=True)
    client.find_dependency_files = Mock(return_value={"npm": ["package.json"]})
    client.get_file_content = Mock(return_value='{"dependencies": {"lodash": "4.17.21"}}')
    return client


@pytest.fixture
def mock_osv_client():
    """Create a mock OSV client for testing."""
    client = Mock()
    client.query_vulnerabilities = Mock(return_value=[])
    return client


@pytest.fixture
def mock_github_advisories_client():
    """Create a mock GitHub advisories client for testing."""
    client = Mock()
    client.query_vulnerabilities = Mock(return_value=[])
    return client


@pytest.fixture
def mock_auth_manager():
    """Create a mock authentication manager for testing."""
    with patch('src.sbom_agent.auth.auth_manager') as mock_auth:
        mock_auth.is_authenticated.return_value = True
        mock_auth.access_token = "mock-token"
        yield mock_auth


@pytest.fixture(autouse=True)
def mock_environment_variables():
    """Mock environment variables for testing."""
    with patch.dict('os.environ', {
        'GITHUB_CLIENT_ID': 'test-client-id',
        'GITHUB_CLIENT_SECRET': 'test-client-secret',
        'LOG_LEVEL': 'DEBUG',
        'DEPLOYMENT_ENV': 'test'
    }):
        yield


class MockStreamingQueue:
    """Mock streaming queue for testing."""
    
    def __init__(self):
        self.messages = []
        self._finished = False
    
    async def put(self, message):
        """Add message to queue."""
        self.messages.append(message)
    
    async def finish(self):
        """Mark queue as finished."""
        self._finished = True
    
    async def stream(self):
        """Stream messages."""
        for message in self.messages:
            yield message
        if self._finished:
            return


@pytest.fixture
def mock_streaming_queue():
    """Create a mock streaming queue for testing."""
    return MockStreamingQueue()


# Test data fixtures
@pytest.fixture
def sample_package_json():
    """Sample package.json content for testing."""
    return '''
    {
        "name": "test-project",
        "version": "1.0.0",
        "dependencies": {
            "lodash": "^4.17.21",
            "express": "4.18.2",
            "axios": "~1.1.0"
        },
        "devDependencies": {
            "jest": "^29.0.0",
            "eslint": "8.25.0"
        }
    }
    '''


@pytest.fixture
def sample_requirements_txt():
    """Sample requirements.txt content for testing."""
    return '''
    # Core dependencies
    django==4.1.0
    requests>=2.28.0
    psycopg2-binary==2.9.3
    
    # Development dependencies
    pytest==7.1.2
    black>=22.0.0
    '''


@pytest.fixture
def sample_pom_xml():
    """Sample pom.xml content for testing."""
    return '''
    <?xml version="1.0" encoding="UTF-8"?>
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <modelVersion>4.0.0</modelVersion>
        <groupId>com.example</groupId>
        <artifactId>test-project</artifactId>
        <version>1.0.0</version>
        
        <dependencies>
            <dependency>
                <groupId>org.springframework</groupId>
                <artifactId>spring-core</artifactId>
                <version>5.3.21</version>
            </dependency>
            <dependency>
                <groupId>junit</groupId>
                <artifactId>junit</artifactId>
                <version>4.13.2</version>
                <scope>test</scope>
            </dependency>
        </dependencies>
    </project>
    '''


@pytest.fixture
def sample_cargo_toml():
    """Sample Cargo.toml content for testing."""
    return '''
    [package]
    name = "test-project"
    version = "0.1.0"
    edition = "2021"
    
    [dependencies]
    serde = { version = "1.0", features = ["derive"] }
    tokio = { version = "1.0", features = ["full"] }
    reqwest = "0.11"
    
    [dev-dependencies]
    criterion = "0.4"
    '''


# Pytest markers for different test categories
def pytest_configure(config):
    """Configure pytest markers."""
    config.addinivalue_line(
        "markers", "unit: mark test as a unit test"
    )
    config.addinivalue_line(
        "markers", "integration: mark test as an integration test"
    )
    config.addinivalue_line(
        "markers", "e2e: mark test as an end-to-end test"
    )
    config.addinivalue_line(
        "markers", "slow: mark test as slow running"
    )


# Skip tests that require network access in CI
@pytest.fixture(autouse=True)
def skip_network_tests(request):
    """Skip network tests in CI environment."""
    import os
    
    if request.node.get_closest_marker('network') and os.getenv('CI'):
        pytest.skip('Skipping network test in CI environment')


# Cleanup fixture
@pytest.fixture(autouse=True)
def cleanup_after_test():
    """Cleanup after each test."""
    yield
    # Add any cleanup logic here if needed
    pass