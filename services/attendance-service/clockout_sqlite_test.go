package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/gofiber/fiber/v2"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// sqliteTestDB builds an in-memory database for handler tests. It swaps the
// package-level db for the duration of the test and restores it afterwards.
func sqliteTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())
	testDatabase, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("failed to open sqlite test database: %v", err)
	}
	if err := testDatabase.AutoMigrate(
		&AttendanceRecord{}, &AnomalyLog{}, &Shift{}, &Roster{}, &EmployeeShift{},
	); err != nil {
		t.Fatalf("failed to migrate sqlite test schema: %v", err)
	}
	previous := db
	db = testDatabase
	t.Cleanup(func() { db = previous })
	return testDatabase
}

func seedOpenRecord(t *testing.T, testDatabase *gorm.DB, employeeID, date string) AttendanceRecord {
	t.Helper()
	record := AttendanceRecord{
		TenantID:   "tenant-1",
		EmployeeID: employeeID,
		Date:       date,
		ClockIn:    time.Now().UTC().Add(-9 * time.Hour),
		Status:     "PRESENT",
		Method:     "manual",
	}
	if err := testDatabase.Create(&record).Error; err != nil {
		t.Fatalf("failed to seed attendance record: %v", err)
	}
	return record
}

func clockOutApp() *fiber.App {
	return tenantTestApp("tenant-1", func(app *fiber.App) {
		app.Post("/api/attendance/clock-out", clockOut)
	})
}

func TestClockOutIsIdempotent(t *testing.T) {
	testDatabase := sqliteTestDB(t)
	record := seedOpenRecord(t, testDatabase, "emp-1", "2026-05-04")
	app := clockOutApp()
	body := fmt.Sprintf(`{"employeeId":%q,"localDate":%q}`, record.EmployeeID, record.Date)

	code, first := doJSON(t, app, "POST", "/api/attendance/clock-out", body)
	if code != 200 {
		t.Fatalf("expected 200 on first clock-out, got %d (%v)", code, first)
	}
	firstClockOut, _ := first["clockOut"].(string)
	if firstClockOut == "" {
		t.Fatalf("expected a clockOut timestamp, got %v", first)
	}

	code, second := doJSON(t, app, "POST", "/api/attendance/clock-out", body)
	if code != 200 {
		t.Fatalf("expected 200 on retried clock-out, got %d (%v)", code, second)
	}
	if got, _ := second["clockOut"].(string); got != firstClockOut {
		t.Errorf("expected retry to return the original clock-out %q, got %q", firstClockOut, got)
	}

	var count int64
	testDatabase.Model(&AttendanceRecord{}).Where("employee_id = ?", record.EmployeeID).Count(&count)
	if count != 1 {
		t.Errorf("expected a single attendance record, got %d", count)
	}
}

func TestClockOutWithoutDateFindsOpenRecord(t *testing.T) {
	testDatabase := sqliteTestDB(t)
	// The stored date is the employee's local date and deliberately does not
	// match the server's UTC date.
	localDate := time.Now().UTC().AddDate(0, 0, -1).Format("2006-01-02")
	record := seedOpenRecord(t, testDatabase, "emp-2", localDate)
	app := clockOutApp()
	body := fmt.Sprintf(`{"employeeId":%q}`, record.EmployeeID)

	code, first := doJSON(t, app, "POST", "/api/attendance/clock-out", body)
	if code != 200 {
		t.Fatalf("expected 200 when localDate is omitted, got %d (%v)", code, first)
	}
	firstClockOut, _ := first["clockOut"].(string)
	if firstClockOut == "" {
		t.Fatalf("expected a clockOut timestamp, got %v", first)
	}

	code, second := doJSON(t, app, "POST", "/api/attendance/clock-out", body)
	if code != 200 {
		t.Fatalf("expected 200 on retried clock-out, got %d (%v)", code, second)
	}
	if got, _ := second["clockOut"].(string); got != firstClockOut {
		t.Errorf("expected retry to return the original clock-out %q, got %q", firstClockOut, got)
	}
}

func TestClockOutUnknownEmployeeReturns404(t *testing.T) {
	sqliteTestDB(t)
	app := clockOutApp()

	code, _ := doJSON(t, app, "POST", "/api/attendance/clock-out", `{"employeeId":"nobody","localDate":"2026-05-04"}`)
	if code != 404 {
		t.Errorf("expected 404 for an employee with no records, got %d", code)
	}
}

func TestClockOutRejectsMalformedDate(t *testing.T) {
	sqliteTestDB(t)
	app := clockOutApp()

	code, _ := doJSON(t, app, "POST", "/api/attendance/clock-out", `{"employeeId":"emp-1","localDate":"04-05-2026"}`)
	if code != 400 {
		t.Errorf("expected 400 for a malformed localDate, got %d", code)
	}
}
