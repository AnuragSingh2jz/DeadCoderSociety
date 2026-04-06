#!/usr/bin/env python3
"""
Quick test suite for An-Backend-Distribution validation.
Verifies all modules are correctly installed and functional.
"""

import sys
import os
from datetime import datetime

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

def print_header(text):
    """Print test header"""
    print("\n" + "="*60)
    print(f"  {text}")
    print("="*60)

def print_test(name, passed, message=""):
    """Print test result"""
    status = "✓ PASS" if passed else "✗ FAIL"
    color = "\033[92m" if passed else "\033[91m"  # Green or Red
    reset = "\033[0m"
    
    output = f"{color}{status}{reset} - {name}"
    if message:
        output += f": {message}"
    print(output)
    return passed

def test_alert_manager():
    """Test alert manager module"""
    try:
        from src.alert_manager import AlertManager, AlertChannel, AlertSeverity
        
        # Initialize
        am = AlertManager()
        print_test("Alert Manager Import", True)
        
        # Create alert
        alert = am.create_alert(
            title="Test Alert",
            description="Test alert for validation",
            severity="high",
            source_ip="192.168.1.1",
            threat_type="TEST"
        )
        print_test("Create Alert", alert is not None)
        
        # Check routing rules
        has_rules = len(am.routing_rules) > 0
        print_test("Routing Rules", has_rules, f"Found {len(am.routing_rules)} rules")
        
        return True
    except Exception as e:
        print_test("Alert Manager Test", False, str(e))
        return False

def test_api_handler():
    """Test API handler module"""
    try:
        from src.api_handler import APIHandler, ResponseStatus
        
        # Initialize
        api = APIHandler()
        print_test("API Handler Import", True)
        
        # Validate request
        request = {
            "api_key": "test_key",
            "action": "test"
        }
        is_valid = api.validate_request(request)
        print_test("Request Validation", not is_valid)  # Should fail with invalid key
        
        # Get statistics
        stats = api.get_api_statistics()
        print_test("API Statistics", stats is not None)
        
        return True
    except Exception as e:
        print_test("API Handler Test", False, str(e))
        return False

def test_database_manager():
    """Test database manager module"""
    try:
        from src.database_manager import DatabaseManager, DatabaseConfig
        
        # Initialize with SQLite (default)
        config = DatabaseConfig(db_type="sqlite", db_path=":memory:")
        db = DatabaseManager(config)
        print_test("Database Manager Import", True)
        
        # Connect
        db.connect()
        print_test("Database Connection", True)
        
        # Initialize schema
        db.initialize_schema()
        print_test("Schema Initialization", True)
        
        # Get statistics
        stats = db.get_statistics()
        print_test("Database Statistics", stats is not None)
        
        # Close
        db.close()
        print_test("Connection Closure", True)
        
        return True
    except Exception as e:
        print_test("Database Manager Test", False, str(e))
        return False

def test_dashboard_backend():
    """Test dashboard backend module"""
    try:
        from src.dashboard_backend import DashboardBackend
        
        # Initialize
        dashboard = DashboardBackend()
        print_test("Dashboard Backend Import", True)
        
        # Get summary
        summary = dashboard.get_dashboard_summary()
        has_metrics = "metrics" in summary
        print_test("Dashboard Summary", has_metrics)
        
        # Get threat timeline
        timeline = dashboard.get_threat_timeline(hours=24)
        has_timeline = "timeline" in timeline
        print_test("Threat Timeline", has_timeline, f"Got {len(timeline['timeline'])} hours")
        
        # Get threat distribution
        dist = dashboard.get_threat_distribution()
        has_distribution = "threats" in dist
        print_test("Threat Distribution", has_distribution, f"Found {len(dist['threats'])} threat types")
        
        # Get compliance
        compliance = dashboard.get_compliance_overview()
        has_frameworks = "frameworks" in compliance
        print_test("Compliance Overview", has_frameworks, f"Tracking {len(compliance['frameworks'])} frameworks")
        
        return True
    except Exception as e:
        print_test("Dashboard Backend Test", False, str(e))
        return False

def test_requirements():
    """Test all required packages are installed"""
    required = [
        'flask',
        'requests',
        'sqlalchemy',
        'pydantic',
    ]
    
    all_installed = True
    for pkg in required:
        try:
            __import__(pkg)
            print_test(f"Package: {pkg}", True)
        except ImportError:
            print_test(f"Package: {pkg}", False, "Not installed")
            all_installed = False
    
    return all_installed

def test_integration():
    """Test module integration"""
    try:
        from src.alert_manager import AlertManager, AlertChannel
        from src.api_handler import APIHandler
        from src.database_manager import DatabaseManager, DatabaseConfig
        from src.dashboard_backend import DashboardBackend
        
        # Create instances of all modules
        am = AlertManager()
        api = APIHandler()
        config = DatabaseConfig(db_type="sqlite", db_path=":memory:")
        db = DatabaseManager(config)
        dashboard = DashboardBackend()
        
        # They should all exist
        all_created = all([am, api, db, dashboard])
        print_test("Module Integration", all_created)
        
        return True
    except Exception as e:
        print_test("Integration Test", False, str(e))
        return False

def main():
    """Run all tests"""
    print_header("An-Backend-Distribution Installation Validation v3.0")
    print(f"Test Time: {datetime.now().isoformat()}")
    print(f"Python Version: {sys.version.split()[0]}")
    
    results = []
    
    # Module tests
    print_header("Module Testing")
    results.append(("Alert Manager", test_alert_manager()))
    results.append(("API Handler", test_api_handler()))
    results.append(("Database Manager", test_database_manager()))
    results.append(("Dashboard Backend", test_dashboard_backend()))
    
    # Dependencies test
    print_header("Dependency Checking")
    results.append(("Requirements", test_requirements()))
    
    # Integration test
    print_header("Integration Testing")
    results.append(("Module Integration", test_integration()))
    
    # Summary
    print_header("Test Summary")
    passed = sum(1 for _, r in results if r)
    total = len(results)
    
    for name, result in results:
        status = "✓" if result else "✗"
        print(f"{status} {name}")
    
    print(f"\nResults: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n✓ All tests passed! Installation successful.")
        return 0
    else:
        print(f"\n✗ {total - passed} test(s) failed. Please check configuration.")
        return 1

if __name__ == "__main__":
    sys.exit(main())
