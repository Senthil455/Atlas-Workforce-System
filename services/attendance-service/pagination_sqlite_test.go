package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gofiber/fiber/v2"
	"gorm.io/gorm"
)

func seedAttendanceRows(t *testing.T, testDatabase *gorm.DB, tenantID, status string, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		row := AttendanceRecord{
			TenantID:   tenantID,
			EmployeeID: fmt.Sprintf("%s-emp-%d", status, i),
			Date:       "2026-05-04",
			Status:     status,
		}
		if err := testDatabase.Create(&row).Error; err != nil {
			t.Fatalf("failed to seed attendance row: %v", err)
		}
	}
}

func getAttendanceList(t *testing.T, path string) (int, []json.RawMessage, map[string]string) {
	t.Helper()
	app := tenantTestApp("tenant-1", func(app *fiber.App) {
		app.Get("/api/attendance/", listAttendance)
	})
	resp, err := app.Test(httptest.NewRequest("GET", path, nil))
	if err != nil {
		t.Fatalf("app test failed: %v", err)
	}
	var rows []json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		t.Fatalf("failed to decode body: %v", err)
	}
	headers := map[string]string{
		"total":     resp.Header.Get("X-Total-Count"),
		"page":      resp.Header.Get("X-Page"),
		"page_size": resp.Header.Get("X-Page-Size"),
	}
	return resp.StatusCode, rows, headers
}

func TestListAttendancePagingHeaders(t *testing.T) {
	testDatabase := sqliteTestDB(t)
	seedAttendanceRows(t, testDatabase, "tenant-1", "PRESENT", 13)
	seedAttendanceRows(t, testDatabase, "tenant-1", "LATE", 12)
	seedAttendanceRows(t, testDatabase, "tenant-2", "PRESENT", 5)

	code, rows, headers := getAttendanceList(t, "/api/attendance/?page=2&page_size=10&status=PRESENT")
	if code != 200 {
		t.Fatalf("expected 200, got %d", code)
	}
	if headers["total"] != "13" {
		t.Errorf("expected total 13 for the filtered tenant, got %q", headers["total"])
	}
	if headers["page"] != "2" {
		t.Errorf("expected page 2, got %q", headers["page"])
	}
	if headers["page_size"] != "10" {
		t.Errorf("expected page_size 10, got %q", headers["page_size"])
	}
	if len(rows) != 3 {
		t.Errorf("expected the last 3 of 13 rows on page 2, got %d", len(rows))
	}
}

func TestListAttendancePagingCap(t *testing.T) {
	testDatabase := sqliteTestDB(t)
	seedAttendanceRows(t, testDatabase, "tenant-1", "PRESENT", 25)

	code, rows, headers := getAttendanceList(t, "/api/attendance/?page_size=1000")
	if code != 200 {
		t.Fatalf("expected 200, got %d", code)
	}
	if headers["page_size"] != strconv.Itoa(100) {
		t.Errorf("expected page_size to be capped at 100, got %q", headers["page_size"])
	}
	if headers["total"] != "25" {
		t.Errorf("expected total 25, got %q", headers["total"])
	}
	if len(rows) != 25 {
		t.Errorf("expected 25 rows on a single capped page, got %d", len(rows))
	}
}

func TestListAttendanceEmptyPage(t *testing.T) {
	testDatabase := sqliteTestDB(t)
	seedAttendanceRows(t, testDatabase, "tenant-1", "PRESENT", 3)

	code, rows, headers := getAttendanceList(t, "/api/attendance/?employeeId=nobody")
	if code != 200 {
		t.Fatalf("expected 200, got %d", code)
	}
	if headers["total"] != "0" {
		t.Errorf("expected total 0, got %q", headers["total"])
	}
	if rows == nil || len(rows) != 0 {
		t.Errorf("expected an empty array, got %v", rows)
	}
}
