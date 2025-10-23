"""Unit tests for dependency parsers."""

import pytest
from datetime import datetime

from src.sbom_agent.parsers import (
    NPMParser, PipParser, MavenParser, GradleParser,
    CargoParser, GoModParser, ComposerParser, NuGetParser
)
from src.sbom_agent.models import PackageManager
from src.sbom_agent.exceptions import DependencyParsingError


class TestNPMParser:
    """Test cases for NPM parser."""
    
    def setup_method(self):
        self.parser = NPMParser()
    
    def test_can_parse_npm_files(self):
        """Test NPM parser can identify supported files."""
        assert self.parser.can_parse("package.json")
        assert self.parser.can_parse("package-lock.json")
        assert self.parser.can_parse("yarn.lock")
        assert not self.parser.can_parse("requirements.txt")
    
    @pytest.mark.asyncio
    async def test_parse_package_json(self):
        """Test parsing package.json file."""
        content = '''
        {
            "name": "test-project",
            "version": "1.0.0",
            "dependencies": {
                "express": "^4.18.0",
                "lodash": "4.17.21"
            },
            "devDependencies": {
                "jest": "^29.0.0"
            }
        }
        '''
        
        dependencies = await self.parser.parse(content, "package.json")
        
        assert len(dependencies) == 3
        
        # Check express dependency
        express_dep = next(d for d in dependencies if d.name == "express")
        assert express_dep.version == "4.18.0"
        assert express_dep.package_manager == PackageManager.NPM
        assert express_dep.file_path == "package.json"
        
        # Check lodash dependency
        lodash_dep = next(d for d in dependencies if d.name == "lodash")
        assert lodash_dep.version == "4.17.21"
        
        # Check jest dev dependency
        jest_dep = next(d for d in dependencies if d.name == "jest")
        assert jest_dep.version == "29.0.0"
    
    @pytest.mark.asyncio
    async def test_parse_package_lock_json(self):
        """Test parsing package-lock.json file."""
        content = '''
        {
            "name": "test-project",
            "version": "1.0.0",
            "packages": {
                "": {
                    "name": "test-project",
                    "version": "1.0.0"
                },
                "node_modules/express": {
                    "name": "express",
                    "version": "4.18.2",
                    "resolved": "https://registry.npmjs.org/express/-/express-4.18.2.tgz"
                }
            }
        }
        '''
        
        dependencies = await self.parser.parse(content, "package-lock.json")
        
        assert len(dependencies) == 1
        express_dep = dependencies[0]
        assert express_dep.name == "express"
        assert express_dep.version == "4.18.2"
        assert express_dep.source_url == "https://registry.npmjs.org/express/-/express-4.18.2.tgz"
    
    @pytest.mark.asyncio
    async def test_parse_yarn_lock(self):
        """Test parsing yarn.lock file."""
        content = '''
        # yarn lockfile v1

        express@^4.18.0:
          version "4.18.2"
          resolved "https://registry.yarnpkg.com/express/-/express-4.18.2.tgz"
          
        lodash@4.17.21:
          version "4.17.21"
          resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"
        '''
        
        dependencies = await self.parser.parse(content, "yarn.lock")
        
        assert len(dependencies) == 2
        
        express_dep = next(d for d in dependencies if d.name == "express")
        assert express_dep.version == "4.18.2"
        
        lodash_dep = next(d for d in dependencies if d.name == "lodash")
        assert lodash_dep.version == "4.17.21"
    
    @pytest.mark.asyncio
    async def test_parse_invalid_json(self):
        """Test handling of invalid JSON."""
        content = '{ invalid json'
        
        with pytest.raises(DependencyParsingError, match="Invalid JSON format"):
            await self.parser.parse(content, "package.json")


class TestPipParser:
    """Test cases for pip parser."""
    
    def setup_method(self):
        self.parser = PipParser()
    
    def test_can_parse_pip_files(self):
        """Test pip parser can identify supported files."""
        assert self.parser.can_parse("requirements.txt")
        assert self.parser.can_parse("Pipfile")
        assert self.parser.can_parse("Pipfile.lock")
        assert self.parser.can_parse("pyproject.toml")
        assert not self.parser.can_parse("package.json")
    
    @pytest.mark.asyncio
    async def test_parse_requirements_txt(self):
        """Test parsing requirements.txt file."""
        content = '''
        # This is a comment
        requests==2.28.1
        flask>=2.0.0
        django~=4.1.0
        numpy
        # Another comment
        pytest==7.1.2
        '''
        
        dependencies = await self.parser.parse(content, "requirements.txt")
        
        assert len(dependencies) == 5
        
        # Check requests dependency
        requests_dep = next(d for d in dependencies if d.name == "requests")
        assert requests_dep.version == "2.28.1"
        assert requests_dep.package_manager == PackageManager.PIP
        
        # Check flask dependency
        flask_dep = next(d for d in dependencies if d.name == "flask")
        assert flask_dep.version == "2.0.0"
        
        # Check numpy (no version specified)
        numpy_dep = next(d for d in dependencies if d.name == "numpy")
        assert numpy_dep.version == "unknown"
    
    @pytest.mark.asyncio
    async def test_parse_pipfile(self):
        """Test parsing Pipfile."""
        content = '''
        [packages]
        requests = "*"
        flask = ">=2.0.0"
        django = {version = "~=4.1.0"}
        
        [dev-packages]
        pytest = "*"
        '''
        
        dependencies = await self.parser.parse(content, "Pipfile")
        
        assert len(dependencies) == 4
        
        requests_dep = next(d for d in dependencies if d.name == "requests")
        assert requests_dep.version == "*"
        
        django_dep = next(d for d in dependencies if d.name == "django")
        assert django_dep.version == "4.1.0"
    
    @pytest.mark.asyncio
    async def test_parse_pyproject_toml(self):
        """Test parsing pyproject.toml file."""
        content = '''
        [project]
        dependencies = [
            "requests>=2.28.0",
            "flask==2.2.0",
            "click"
        ]
        
        [project.optional-dependencies]
        dev = [
            "pytest>=7.0.0",
            "black"
        ]
        '''
        
        dependencies = await self.parser.parse(content, "pyproject.toml")
        
        assert len(dependencies) == 5
        
        requests_dep = next(d for d in dependencies if d.name == "requests")
        assert requests_dep.version == "2.28.0"
        
        flask_dep = next(d for d in dependencies if d.name == "flask")
        assert flask_dep.version == "2.2.0"


class TestMavenParser:
    """Test cases for Maven parser."""
    
    def setup_method(self):
        self.parser = MavenParser()
    
    def test_can_parse_maven_files(self):
        """Test Maven parser can identify supported files."""
        assert self.parser.can_parse("pom.xml")
        assert not self.parser.can_parse("build.gradle")
    
    @pytest.mark.asyncio
    async def test_parse_pom_xml(self):
        """Test parsing pom.xml file."""
        content = '''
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
        
        dependencies = await self.parser.parse(content, "pom.xml")
        
        assert len(dependencies) == 2
        
        spring_dep = next(d for d in dependencies if "spring-core" in d.name)
        assert spring_dep.name == "org.springframework:spring-core"
        assert spring_dep.version == "5.3.21"
        assert spring_dep.package_manager == PackageManager.MAVEN
        
        junit_dep = next(d for d in dependencies if "junit" in d.name)
        assert junit_dep.name == "junit:junit"
        assert junit_dep.version == "4.13.2"
    
    @pytest.mark.asyncio
    async def test_parse_invalid_xml(self):
        """Test handling of invalid XML."""
        content = '<project><invalid></project>'
        
        with pytest.raises(DependencyParsingError, match="Invalid XML"):
            await self.parser.parse(content, "pom.xml")


class TestCargoParser:
    """Test cases for Cargo parser."""
    
    def setup_method(self):
        self.parser = CargoParser()
    
    def test_can_parse_cargo_files(self):
        """Test Cargo parser can identify supported files."""
        assert self.parser.can_parse("Cargo.toml")
        assert self.parser.can_parse("Cargo.lock")
        assert not self.parser.can_parse("package.json")
    
    @pytest.mark.asyncio
    async def test_parse_cargo_toml(self):
        """Test parsing Cargo.toml file."""
        content = '''
        [package]
        name = "test-project"
        version = "0.1.0"
        
        [dependencies]
        serde = "1.0"
        tokio = { version = "1.0", features = ["full"] }
        
        [dev-dependencies]
        criterion = "0.4"
        '''
        
        dependencies = await self.parser.parse(content, "Cargo.toml")
        
        assert len(dependencies) == 3
        
        serde_dep = next(d for d in dependencies if d.name == "serde")
        assert serde_dep.version == "1.0"
        assert serde_dep.package_manager == PackageManager.CARGO
        
        tokio_dep = next(d for d in dependencies if d.name == "tokio")
        assert tokio_dep.version == "1.0"
    
    @pytest.mark.asyncio
    async def test_parse_cargo_lock(self):
        """Test parsing Cargo.lock file."""
        content = '''
        # This file is automatically @generated by Cargo.
        # It is not intended for manual editing.
        version = 3
        
        [[package]]
        name = "serde"
        version = "1.0.144"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        
        [[package]]
        name = "tokio"
        version = "1.21.0"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        '''
        
        dependencies = await self.parser.parse(content, "Cargo.lock")
        
        assert len(dependencies) == 2
        
        serde_dep = next(d for d in dependencies if d.name == "serde")
        assert serde_dep.version == "1.0.144"
        assert serde_dep.source_url == "registry+https://github.com/rust-lang/crates.io-index"


class TestGoModParser:
    """Test cases for Go modules parser."""
    
    def setup_method(self):
        self.parser = GoModParser()
    
    def test_can_parse_go_files(self):
        """Test Go parser can identify supported files."""
        assert self.parser.can_parse("go.mod")
        assert self.parser.can_parse("go.sum")
        assert not self.parser.can_parse("package.json")
    
    @pytest.mark.asyncio
    async def test_parse_go_mod(self):
        """Test parsing go.mod file."""
        content = '''
        module example.com/myproject
        
        go 1.19
        
        require (
            github.com/gin-gonic/gin v1.8.1
            github.com/stretchr/testify v1.8.0
        )
        
        require github.com/gorilla/mux v1.8.0 // indirect
        '''
        
        dependencies = await self.parser.parse(content, "go.mod")
        
        assert len(dependencies) == 3
        
        gin_dep = next(d for d in dependencies if "gin-gonic/gin" in d.name)
        assert gin_dep.name == "github.com/gin-gonic/gin"
        assert gin_dep.version == "v1.8.1"
        assert gin_dep.package_manager == PackageManager.GO_MOD
    
    @pytest.mark.asyncio
    async def test_parse_go_sum(self):
        """Test parsing go.sum file."""
        content = '''
        github.com/gin-gonic/gin v1.8.1 h1:4+fr/el88TOO3ewCmQr8cx/CtZ/umlIRIs5M4NTNjf8=
        github.com/gin-gonic/gin v1.8.1/go.mod h1:ji8BvRH1azfM+SYow9zQ6SZMvR8qOMdHmWbZOot6BSg=
        github.com/stretchr/testify v1.8.0 h1:pSgiaMZlXftHpm5L7V1+rVB+AZJydKsMxsQBIJw4PKk=
        '''
        
        dependencies = await self.parser.parse(content, "go.sum")
        
        # Should deduplicate entries (go.sum has both module and module/go.mod entries)
        assert len(dependencies) == 2
        
        gin_dep = next(d for d in dependencies if "gin-gonic/gin" in d.name)
        assert gin_dep.version == "v1.8.1"


class TestErrorHandling:
    """Test error handling across all parsers."""
    
    @pytest.mark.asyncio
    async def test_empty_content(self):
        """Test handling of empty content."""
        parser = NPMParser()
        
        with pytest.raises(DependencyParsingError):
            await parser.parse("", "package.json")
    
    @pytest.mark.asyncio
    async def test_malformed_content(self):
        """Test handling of malformed content."""
        parser = PipParser()
        
        # This should not raise an error, just return empty list
        dependencies = await parser.parse("not a valid requirements file", "requirements.txt")
        assert len(dependencies) == 0
    
    @pytest.mark.asyncio
    async def test_unsupported_file(self):
        """Test handling of unsupported file types."""
        parser = NPMParser()
        
        with pytest.raises(DependencyParsingError, match="Unsupported NPM file"):
            await parser.parse("{}", "unsupported.txt")


class TestVersionNormalization:
    """Test version normalization across parsers."""
    
    def test_npm_version_normalization(self):
        """Test NPM version normalization."""
        parser = NPMParser()
        
        assert parser._normalize_version("^4.18.0") == "4.18.0"
        assert parser._normalize_version("~1.2.3") == "1.2.3"
        assert parser._normalize_version(">=2.0.0") == "2.0.0"
        assert parser._normalize_version("1.0.0 - 2.0.0") == "1.0.0"
        assert parser._normalize_version("") == "unknown"
    
    def test_pip_version_normalization(self):
        """Test pip version normalization."""
        parser = PipParser()
        
        assert parser._normalize_version("==2.28.1") == "2.28.1"
        assert parser._normalize_version(">=2.0.0") == "2.0.0"
        assert parser._normalize_version("~=4.1.0") == "4.1.0"
        assert parser._normalize_version("") == "unknown"


if __name__ == "__main__":
    pytest.main([__file__])