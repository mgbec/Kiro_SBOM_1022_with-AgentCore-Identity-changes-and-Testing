#!/usr/bin/env python3
"""
Test runner script for SBOM Security Agent.

This script provides different test execution options and generates
comprehensive test reports.
"""

import sys
import subprocess
import argparse
from pathlib import Path


def run_command(cmd, description):
    """Run a command and handle errors."""
    print(f"\n{'='*60}")
    print(f"Running: {description}")
    print(f"Command: {' '.join(cmd)}")
    print('='*60)
    
    try:
        result = subprocess.run(cmd, check=True, capture_output=False)
        print(f"✅ {description} completed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ {description} failed with exit code {e.returncode}")
        return False
    except FileNotFoundError:
        print(f"❌ Command not found: {cmd[0]}")
        print("Please ensure pytest is installed: pip install pytest pytest-asyncio")
        return False


def run_unit_tests():
    """Run unit tests only."""
    cmd = ["python", "-m", "pytest", "tests/test_parsers.py", "tests/test_models.py", "-m", "unit", "-v"]
    return run_command(cmd, "Unit Tests")


def run_integration_tests():
    """Run integration tests only."""
    cmd = ["python", "-m", "pytest", "tests/test_vulnerability_integration.py", "-m", "integration", "-v"]
    return run_command(cmd, "Integration Tests")


def run_e2e_tests():
    """Run end-to-end tests only."""
    cmd = ["python", "-m", "pytest", "tests/test_end_to_end.py", "-m", "e2e", "-v"]
    return run_command(cmd, "End-to-End Tests")


def run_all_tests():
    """Run all tests."""
    cmd = ["python", "-m", "pytest", "tests/", "-v"]
    return run_command(cmd, "All Tests")


def run_tests_with_coverage():
    """Run tests with coverage report."""
    cmd = [
        "python", "-m", "pytest", 
        "tests/", 
        "--cov=src", 
        "--cov-report=html", 
        "--cov-report=term-missing",
        "--cov-report=xml",
        "-v"
    ]
    return run_command(cmd, "Tests with Coverage")


def run_fast_tests():
    """Run fast tests only (exclude slow tests)."""
    cmd = ["python", "-m", "pytest", "tests/", "-m", "not slow", "-v"]
    return run_command(cmd, "Fast Tests")


def run_specific_test(test_path):
    """Run a specific test file or test function."""
    cmd = ["python", "-m", "pytest", test_path, "-v"]
    return run_command(cmd, f"Specific Test: {test_path}")


def check_test_dependencies():
    """Check if required test dependencies are installed."""
    required_packages = [
        "pytest",
        "pytest-asyncio",
        "pytest-mock"
    ]
    
    missing_packages = []
    
    for package in required_packages:
        try:
            __import__(package.replace("-", "_"))
        except ImportError:
            missing_packages.append(package)
    
    if missing_packages:
        print("❌ Missing required test dependencies:")
        for package in missing_packages:
            print(f"   - {package}")
        print("\nInstall missing dependencies with:")
        print(f"   pip install {' '.join(missing_packages)}")
        return False
    
    print("✅ All test dependencies are installed")
    return True


def main():
    """Main test runner function."""
    parser = argparse.ArgumentParser(description="SBOM Security Agent Test Runner")
    parser.add_argument(
        "test_type",
        choices=["unit", "integration", "e2e", "all", "coverage", "fast", "check"],
        nargs="?",
        default="all",
        help="Type of tests to run"
    )
    parser.add_argument(
        "--specific",
        help="Run a specific test file or test function (e.g., tests/test_parsers.py::TestNPMParser::test_parse_package_json)"
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Verbose output"
    )
    
    args = parser.parse_args()
    
    print("🧪 SBOM Security Agent Test Runner")
    print("="*50)
    
    # Check dependencies first
    if not check_test_dependencies():
        sys.exit(1)
    
    success = True
    
    if args.specific:
        success = run_specific_test(args.specific)
    elif args.test_type == "unit":
        success = run_unit_tests()
    elif args.test_type == "integration":
        success = run_integration_tests()
    elif args.test_type == "e2e":
        success = run_e2e_tests()
    elif args.test_type == "coverage":
        success = run_tests_with_coverage()
    elif args.test_type == "fast":
        success = run_fast_tests()
    elif args.test_type == "check":
        # Just check dependencies, already done above
        pass
    else:  # "all"
        print("\n🚀 Running comprehensive test suite...")
        
        # Run tests in order of increasing complexity
        success &= run_unit_tests()
        success &= run_integration_tests()
        success &= run_e2e_tests()
    
    print(f"\n{'='*60}")
    if success:
        print("🎉 All tests completed successfully!")
        print("\nNext steps:")
        print("- Review test coverage report (if generated)")
        print("- Check for any warnings in test output")
        print("- Consider adding more tests for edge cases")
    else:
        print("❌ Some tests failed!")
        print("\nTroubleshooting:")
        print("- Check the error messages above")
        print("- Ensure all dependencies are installed")
        print("- Verify test environment setup")
        print("- Run specific failing tests for more details")
    
    print(f"{'='*60}")
    
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()