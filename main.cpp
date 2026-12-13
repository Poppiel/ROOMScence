#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#endif

#include <iostream>
#include <fstream>
#include <string>
#include <iomanip>
#include <sstream>
#include <ctime>
#include <cctype>
#include <cstdlib>
#include <chrono>
#include <random>
#include <mutex>
#include <set>
#include <vector>
#include <thread>
#include "httplib.h"

using namespace std;

// ================= SETTINGS (change these here) =================
// Read a setting from an environment variable, or use the fallback
string envOr(const char* name, const string& fallback) {
    const char* v = getenv(name);
    return (v && *v) ? string(v) : fallback;
}

const int MAX_ROOMS = 12;
const int GRACE_MINUTES = 15;                        // minutes before a reservation expires
// The SA PIN is no longer meant to live in the code. Set it before starting:
//   Windows (cmd):  set ROOMSENSE_PIN=yourpin
//   Linux / macOS:  export ROOMSENSE_PIN=yourpin
const string SA_PIN = envOr("ROOMSENSE_PIN", "1234");
const string GFORM_LINK = "https://docs.google.com/forms/d/e/1FAIpQLSc8jA0llIgbmozZzle4c336r2gwbKhCXdMlYANM7nq3RRBrUw/viewform";
const string VIOLATION_FILE = "roomsense_violations.txt";

struct Room {
    string roomNo, roomName;
    int floor, capacity;
    char status;          // A = Available, R = Reserved now, O = Key is out
    string occupant;
};

struct Booking {
    int room;
    string studentNo, group;
    time_t start, end;
    bool keyOut, immediate;
    bool approved;        // reservations are approved before the key is given
    time_t keyTime;       // when the key was given
    time_t approvedAt;    // when the SA approved
    string proof, proofType;   // GForm screenshot uploaded by the student
    string token;         // secret kept in the booking device's cookie; needed to upload proof
};

vector<Booking> bookings;
Room rooms[MAX_ROOMS];
multiset<string> violators;    // one entry per violation
mutex roomsMutex;

void initializeRooms() {
    const char* names[MAX_ROOMS] = {
        "ME Laboratory", "CE Laboratory", "EE Laboratory",
        "CADBE Drawing Room 1", "CADBE Drawing Room 2", "EE Drawing Room",
        "ECE Lecture Room 1", "ECE Lecture Room 2", "ECE Lecture Room 3",
        "ME Lecture Lab 1", "ME Lecture Lab 2", "ME Lecture Lab 3"};
    const int caps[MAX_ROOMS] = {45, 40, 30, 50, 50, 60, 45, 40, 45, 45, 40, 35};
    for (int i = 0; i < MAX_ROOMS; i++) {
        int floor = i / 3 + 1;
        rooms[i] = {to_string(floor * 100 + i % 3 + 1), names[i], floor, caps[i], 'A', "None"};
    }
    ifstream in(VIOLATION_FILE);
    string line;
    while (getline(in, line)) if (!line.empty()) violators.insert(line);
}

// ================= HELPERS =================
string trimStr(const string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == string::npos) return "";
    return s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}

string upperStr(string s) {
    for (char& c : s) c = toupper(static_cast<unsigned char>(c));
    return s;
}

string htmlEscape(const string& v) {
    string r;
    for (char c : v) {
        if (c == '&') r += "&amp;";
        else if (c == '<') r += "&lt;";
        else if (c == '>') r += "&gt;";
        else if (c == '"') r += "&quot;";
        else if (c == '\'') r += "&#39;";
        else r += c;
    }
    return r;
}

string csvEscape(const string& v) {
    string r = "\"";
    for (char c : v) { if (c == '"') r += '"'; r += c; }
    return r + "\"";
}

string param(const httplib::Request& req, const string& key) {
    return req.has_param(key) ? trimStr(req.get_param_value(key)) : "";
}

bool isDigits(const string& s) {
    return !s.empty() && s.size() <= 9 && s.find_first_not_of("0123456789") == string::npos;
}

// Student numbers: 1-30 letters, digits or dashes (no line breaks, so the violation file stays clean)
bool validStudentNo(const string& s) {
    if (s.empty() || s.size() > 30) return false;
    for (char c : s)
        if (!isalnum(static_cast<unsigned char>(c)) && c != '-') return false;
    return true;
}

// Random secret for one booking (called only while roomsMutex is held)
string makeToken() {
    static mt19937_64 gen([] {
        random_device rd;
        seed_seq seq{rd(), rd(), (unsigned)time(0),
                     (unsigned)chrono::high_resolution_clock::now().time_since_epoch().count()};
        return mt19937_64(seq);
    }());
    stringstream ss;
    ss << hex << setfill('0') << setw(16) << gen() << setw(16) << gen();
    return ss.str();
}

string cookieValue(const httplib::Request& req, const string& name) {
    string all = req.get_header_value("Cookie");
    size_t pos = 0;
    while (pos < all.size()) {
        size_t end = all.find(';', pos);
        if (end == string::npos) end = all.size();
        string part = trimStr(all.substr(pos, end - pos));
        if (part.compare(0, name.size() + 1, name + "=") == 0) return part.substr(name.size() + 1);
        pos = end + 1;
    }
    return "";
}

// Basic security headers; pages change every second, so never cache them
void harden(httplib::Response& res) {
    res.set_header("Cache-Control", "no-store");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("Referrer-Policy", "no-referrer");
}

int findRoomIndex(const string& no) {
    for (int i = 0; i < MAX_ROOMS; i++)
        if (rooms[i].roomNo == no) return i;
    return -1;
}

string formatTime(time_t t, const char* fmt) {
    char buf[32];
    strftime(buf, sizeof(buf), fmt, localtime(&t));
    return buf;
}

int requiredIds(const string& studentNo) { return 1 + (int)violators.count(studentNo); }

// Last moment to claim the key
time_t claimDeadline(const Booking& b) {
    time_t from = b.approved && b.approvedAt > b.start ? b.approvedAt : b.start;
    return from + GRACE_MINUTES * 60;
}

// Live countdown shown on the page
string timer(const Booking& b) {
    long left = (long)(claimDeadline(b) - time(0)) + 1;
    return " <b class='timer' data-left='" + to_string(left) + "'></b>";
}

// Drop unclaimed bookings after the grace period, then update room status
void releaseExpired() {
    time_t now = time(0);
    for (size_t i = bookings.size(); i-- > 0;) {
        const Booking& b = bookings[i];
        if (!b.keyOut && (now > claimDeadline(b) || now >= b.end))
            bookings.erase(bookings.begin() + i);
    }
    for (Room& r : rooms) { r.status = 'A'; r.occupant = "None"; }
    for (const Booking& b : bookings) {
        Room& r = rooms[b.room];
        if (b.keyOut) { r.status = 'O'; r.occupant = b.group; }
        else if (b.start <= now && r.status != 'O') { r.status = 'R'; r.occupant = b.group; }
    }
}

string statusText(char s) {
    return s == 'A' ? "Available" : s == 'R' ? "Reserved (claim key)" : "Occupied";
}

string alertBox(bool ok, const string& msg) {
    return string("<div class='") + (ok ? "ok" : "err") + "'>" + msg + "</div>";
}

// "HH:MM" today (day 0) or tomorrow (day 1), or 0 if invalid
time_t timeOn(int day, const string& v) {
    if (v.size() != 5 || v[2] != ':' || !isDigits(v.substr(0, 2)) || !isDigits(v.substr(3))) return 0;
    int h = stoi(v.substr(0, 2)), m = stoi(v.substr(3));
    if (h > 23 || m > 59) return 0;
    time_t now = time(0);
    tm t = *localtime(&now);
    t.tm_mday += day; t.tm_hour = h; t.tm_min = m; t.tm_sec = 0;
    return mktime(&t);
}

string schedule(const Booking& b) {
    return formatTime(b.start, "%b %d, %I:%M %p") + " - " + formatTime(b.end, "%I:%M %p");
}

string claimWindow(const Booking& b) {
    return formatTime(b.start, "%I:%M %p") + " - " + formatTime(claimDeadline(b), "%I:%M %p");
}

// Only one active booking per student number
bool hasActive(const string& studentNo) {
    for (const Booking& b : bookings)
        if (b.studentNo == studentNo) return true;
    return false;
}

// Occupancy summary used by Analytics and Reports
string summaryText() {
    int a = 0, res = 0, occ = 0, chairs = 0;
    for (const Room& r : rooms) {
        if (r.status == 'A') { a++; chairs += r.capacity; }
        else if (r.status == 'R') res++;
        else occ++;
    }
    stringstream ss;
    ss << "Occupancy: " << fixed << setprecision(1) << (MAX_ROOMS - a) * 100.0 / MAX_ROOMS
       << "% | Available: " << a << " | Occupied: " << occ << " | Reserved: " << res
       << " | Available chairs: " << chairs;
    return ss.str();
}

// ================= FILE EXPORT =================
// Text typed by users must not run as a formula in Excel
string safeCell(const string& v) {
    return csvEscape(!v.empty() && string("=+-@").find(v[0]) != string::npos ? "'" + v : v);
}

// One history row per finished room use
bool saveHistory(const Booking& b, bool violation) {
    const string file = "roomsense_history.csv";
    ifstream check(file);
    bool hasHeader = check.good() && check.peek() != ifstream::traits_type::eof();
    check.close();
    ofstream out(file, ios::app);
    if (!hasHeader)
        out << "Date,Room,Room_Name,Section,Student_Number,Scheduled_Start,Scheduled_End,Key_Given,Key_Returned,Violation\n";
    out << formatTime(b.keyTime, "%Y-%m-%d") << "," << rooms[b.room].roomNo << "," << csvEscape(rooms[b.room].roomName) << ","
        << safeCell(b.group) << "," << safeCell(b.studentNo) << "," << formatTime(b.start, "%I:%M %p") << ","
        << formatTime(b.end, "%I:%M %p") << "," << formatTime(b.keyTime, "%I:%M %p") << ","
        << formatTime(time(0), "%I:%M %p") << "," << (violation ? "Yes" : "No") << "\n";
    out.flush();
    return bool(out);
}

bool saveLogs() {
    string now = formatTime(time(0), "%Y-%m-%d %H:%M:%S");
    ofstream txt("roomsense_report.txt", ios::app);
    ifstream check("roomsense_log.csv");
    bool hasCsv = check.good() && check.peek() != ifstream::traits_type::eof();
    check.close();
    ofstream csv("roomsense_log.csv", ios::app);
    if (!txt || !csv) return false;

    if (!hasCsv) csv << "Timestamp,Room_No,Room_Name,Floor,Capacity,Status,Occupant_Group\n";
    txt << "ROOMSENSE ROOM REPORT - " << now << "\n" << summaryText() << "\n";
    for (const Room& r : rooms) {
        txt << left << setw(6) << r.roomNo << setw(24) << r.roomName
            << setw(22) << statusText(r.status) << r.occupant << "\n";
        csv << csvEscape(now) << "," << r.roomNo << "," << csvEscape(r.roomName) << ","
            << r.floor << "," << r.capacity << "," << csvEscape(statusText(r.status)) << ","
            << csvEscape(r.occupant) << "\n";
    }
    txt << "BOOKINGS\n";
    for (const Booking& b : bookings)
        txt << rooms[b.room].roomNo << "  " << schedule(b) << "  " << b.group << "\n";
    txt << "\n";
    return true;
}

// Student site: pages 1-2 only. Admin site: all (2 = walk-in reservation).
bool allowed(bool admin, int c) { return c >= 1 && c <= (admin ? 7 : 2); }

// Progress bar of the student process
string stepBar(int now) {
    const char* names[4] = {"1. Choose type", "2. Fill in details", "3. SA approval", "4. GForm &amp; return key"};
    string out = "<div class='card'>";
    for (int i = 1; i <= 4; i++)
        out += string("<span style='display:inline-block;margin:4px;padding:6px 10px;border-radius:6px;background:")
             + (i == now ? "#f59e0b;color:#0f172a" : "#0f172a") + "'>" + names[i - 1] + "</span>";
    return out + "</div>";
}

// ================= PAGE LAYOUT =================
string renderLayout(bool admin, int active, const string& content, const string& alert) {
    const char* menu[7] = {"Room Directory", "Use / Reserve", "SA Desk (Key)", "Analytics",
                           "Violations", "Report &amp; Save", "Exit"};
    stringstream ss;
    ss << "<!DOCTYPE html><html><head><meta charset='UTF-8'>"
          "<meta name='viewport' content='width=device-width, initial-scale=1'>"
          "<title>RoomSense</title><style>"
          "body{font-family:Segoe UI,Arial;background:#0f172a;color:#f1f5f9;margin:0}"
          "header{background:#7f1d1d;padding:18px 30px;border-bottom:4px solid #f59e0b}"
          "nav{padding:10px 30px;background:#1e293b;display:flex;gap:8px;flex-wrap:wrap}"
          "nav a{color:#cbd5e1;text-decoration:none;padding:8px 12px;border-radius:6px;background:#0f172a}"
          "nav a.on{background:#f59e0b;color:#0f172a}"
          "main{max-width:1100px;margin:20px auto;padding:0 20px}"
          ".card{background:#1e293b;border-radius:10px;padding:20px;margin-bottom:18px}"
          ".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px}"
          ".box{background:#0f172a;border-radius:8px;padding:14px;border-left:6px solid}"
          ".A{border-color:#10b981}.R{border-color:#f59e0b}.O{border-color:#ef4444}"
          ".ok,.err{padding:12px;border-radius:8px;margin-bottom:16px}.ok{background:#064e3b}.err{background:#7f1d1d}"
          "label{display:block;margin:10px 0 4px}input[type=text],input[type=password],select{padding:9px;width:100%;max-width:340px}"
          "button{margin-top:12px;background:#f59e0b;border:0;padding:10px 16px;border-radius:6px;font-weight:bold;cursor:pointer}"
          "table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #334155;text-align:left}"
          "a{color:#fbbf24}</style></head><body>"
          "<header><h2 style='margin:0'>ROOMSENSE: Room Occupancy &amp; Space Management</h2>"
          "PUP College of Engineering and Architecture (CEA) | CMPE 011 | "
       << (admin ? "STUDENT ASSISTANT / ADMIN" : "STUDENT PORTAL") << "</header><nav>";
    for (int i = 1; i <= 7; i++)
        if (allowed(admin, i))
            ss << "<a href='/?case=" << i << "' class='" << (i == active ? "on" : "") << "'>" << menu[i - 1] << "</a>";
    ss << "</nav><main>" << alert << content;
    if (!admin) ss << "<div class='card'><h3>DOs - Things You Should Do</h3><ul><li>Check room availability before reserving.</li><li>Provide accurate and complete information.</li><li>Arrive on time to claim your room key.</li><li>Present your valid school ID when claiming the key.</li><li>Follow your approved reservation schedule.</li><li>Keep the room clean and return all equipment properly.</li><li>Return the key to the authorized personnel after use.</li></ul><h3>DON&#39;Ts - Things You Should Avoid</h3><ul><li>Do not reserve a room that is already occupied or reserved.</li><li>Do not submit false or incomplete information.</li><li>Do not claim a key using someone else&#39;s ID.</li><li>Do not lend or transfer your room key to others.</li><li>Do not exceed your approved reservation time.</li><li>Do not leave the room dirty or damaged.</li><li>Do not forget to return the key.</li></ul><h3>IMPORTANT: KEY CLAIMING REMINDER</h3><p>You are only given a 15-minute grace period to claim your reserved room key.</p><p>Example: If your reservation is at 10:30 AM, you must claim your key between 10:30 AM and 10:45 AM.</p><p>Failure to claim the key within this period will automatically invalidate your reservation, and the room will become available again.</p></div>";
    ss << "<script>var t0=Date.now();function tick(){document.querySelectorAll('.timer').forEach(function(e){"
          "var s=e.dataset.left-Math.floor((Date.now()-t0)/1000);"
          "if(s<=0){location.href=location.pathname+location.search;return;}"
          "e.textContent='('+Math.floor(s/60)+':'+('0'+s%60).slice(-2)+' left)';});}"
          "tick();setInterval(tick,1000);</script>";
    ss << "</main>"
          "<p style='text-align:center;color:#64748b'>Developed by Guiritan, Saldo, Capus, &amp; Maguindanao | BSME 2-2 (CMPE 011)</p></body></html>";
    return ss.str();
}

// ================= MENU ROUTER =================
// newToken: set when a new booking is made, so the caller can store it in the student's cookie
string processMenuCase(bool admin, int choice, const httplib::Request& req, bool isPost,
                       bool& shouldExit, string& newToken) {
    stringstream body;
    string alert;

    switch (choice) {
    case 1: {   // Room directory
        string f = param(req, "floor");
        int floorFilter = (f == "1" || f == "2" || f == "3" || f == "4") ? stoi(f) : 0;
        const char* floors[5] = {"All Floors", "1st - Laboratory (ME, CE, EE)", "2nd - Drawing (CADBE, EE)",
                                 "3rd - Lecture (ECE)", "4th - Lecture Lab (ME)"};
        body << "<div class='card'><h2>Room Directory</h2><form action='/'><input type='hidden' name='case' value='1'><select name='floor'>";
        for (int i = 0; i < 5; i++)
            body << "<option value='" << i << "'" << (i == floorFilter ? " selected" : "") << ">" << floors[i] << "</option>";
        body << "</select> <button>Filter</button></form></div><div class='grid'>";
        for (const Room& r : rooms) {
            if (floorFilter && r.floor != floorFilter) continue;
            body << "<div class='box " << r.status << "'><h3 style='margin:0'>" << r.roomNo << "</h3>"
                 << r.roomName << "<br>Floor " << r.floor << " | " << r.capacity << " chairs<br><b>"
                 << statusText(r.status) << "</b><br>" << htmlEscape(r.occupant);
            for (const Booking& b : bookings)
                if (&rooms[b.room] == &r) body << "<br><small>" << schedule(b) << "</small>";
            body << "</div>";
        }
        body << "</div>";
        break;
    }
    case 2: {   // Immediate use or reservation
        if (isPost) {
            string no = param(req, "roomNo"), grp = param(req, "occupant");
            string sn = upperStr(param(req, "studentNo")), type = param(req, "type");
            int idx = findRoomIndex(no);
            int day = type == "later" && param(req, "day") == "1" ? 1 : 0;
            time_t now = time(0);
            time_t start = type == "now" ? now : timeOn(day, param(req, "time"));
            time_t end = timeOn(day, param(req, "end"));
            bool clash = false;
            for (const Booking& b : bookings)
                if (b.room == idx && (start < b.end && b.start < end)) clash = true;
            if (grp.empty() || grp.size() > 60 || !validStudentNo(sn))
                alert = alertBox(false, "Enter a valid student number (letters, numbers and dashes only) and your section/group.");
            else if (idx == -1)
                alert = alertBox(false, "Room not found. Enter numbers only, e.g. 101.");
            else if (type != "now" && type != "later")
                alert = alertBox(false, "Choose Immediate or Reservation.");
            else if (start == 0 || start < now - 60)
                alert = alertBox(false, "Choose a start time that has not passed.");
            else if (end == 0 || end <= start)
                alert = alertBox(false, "The end time must be after the start time (1:30 PM is not 1:30 AM).");
            else if (hasActive(sn))
                alert = alertBox(false, "You already have an active reservation or room key.");
            else if (clash || (type == "now" && rooms[idx].status != 'A'))
                alert = alertBox(false, "Room " + no + " is already booked for that time.");
            else {
                Booking nb{idx, sn, grp, start, end, false, type == "now"};
                nb.token = makeToken();
                newToken = nb.token;
                bookings.push_back(nb);
                const Booking& b = bookings.back();
                alert = alertBox(true, "Room " + no + " booked: " + schedule(b) + ". Claim the key between "
                        + claimWindow(b) + ". Bring " + to_string(requiredIds(sn)) + " ID(s).");
                releaseExpired();
            }
        }
        string type = param(req, "type"), mine = upperStr(param(req, "studentNo"));
        if (!mine.empty() && hasActive(mine) && (!isPost || alert.find("class='ok'") != string::npos)) {
            // Step 3 or 4: status of this student's booking
            for (const Booking& b : bookings) {
                if (b.studentNo != mine) continue;
                body << stepBar(b.keyOut ? 4 : 3) << "<div class='card'><h2>Room " << rooms[b.room].roomNo << "</h2><p>"
                     << schedule(b) << "</p>";
                if (!b.keyOut)
                    body << "<p><b>" << (b.approved ? "Approved. Claim your key now." : "Waiting for SA approval.")
                         << "</b> Go to the Student Assistant between " << claimWindow(b)
                         << " with " << requiredIds(mine) << " ID(s)." << (time(0) >= b.start ? "<br>Time left: " + timer(b) : string()) << "</p>";
                else {
                    // Only the device that made the booking may upload the screenshot
                    bool owner = !b.token.empty() && cookieValue(req, "rs_token") == b.token;
                    body << "<p><b>Approved. Your ID was received and the key was released.</b></p>"
                            "<p>When you are done: return the key, then <a href='" << GFORM_LINK
                         << "' target='_blank'>answer the return GForm</a> to get your ID back.</p>";
                    if (owner)
                        body << "<p>Then take a screenshot of the submitted form and upload it here (PNG or JPG).</p>"
                                "<form method='POST' action='/upload' enctype='multipart/form-data'><input type='hidden' name='studentNo' value='"
                             << htmlEscape(mine) << "'><input type='file' name='shot' accept='image/png,image/jpeg' required>"
                                "<br><button>Upload Screenshot</button></form>";
                    else
                        body << "<p>To upload your screenshot, open this page on the same device and browser you used to book.</p>";
                    body << (b.proof.empty() ? "" : "<p><b>Screenshot received. Go to the SA to return the key.</b></p>")
                         << "<a href='/?case=2'><button>Back to Start</button></a>";
                }
                body << "<p><a href='/?case=2&studentNo=" << htmlEscape(mine) << "'>Refresh status</a></p></div>";
            }
        } else if (type != "now" && type != "later") {
            // Step 1: choose the booking type
            body << stepBar(1) << "<div class='card'><h2>What do you need?</h2>"
                    "<a href='/?case=2&type=now'><button>Immediate Use</button></a> "
                    "<a href='/?case=2&type=later'><button>Reservation</button></a></div>"
                    "<div class='card'><h3>Already booked? Check your status</h3><form action='/'>"
                    "<input type='hidden' name='case' value='2'><label>Student Number</label>"
                    "<input type='text' name='studentNo' required><br><button>Check</button></form>";
            if (!mine.empty()) body << "<p>No active booking found.</p>";
            body << "</div>";
        } else {
            // Step 2: details
            body << stepBar(2) << "<div class='card'><h2>" << (type == "now" ? "Immediate Use" : "Reservation")
                 << "</h2><form method='POST' action='/?case=2'><input type='hidden' name='type' value='" << type << "'>";
            if (type == "later")
                body << "<label>Day</label><select name='day'><option value='0'>Today</option><option value='1'>Tomorrow</option></select>"
                        "<label>Start time</label><input type='time' name='time' required>";
            body << "<label>End time</label><input type='time' name='end' required>"
                    "<label>Room Number (e.g. 101)</label><input type='text' name='roomNo' inputmode='numeric' required>"
                    "<label>Student Number of representative</label><input type='text' name='studentNo' required>"
                    "<label>Class Section / Group</label><input type='text' name='occupant' required>"
                    "<br><button>Submit for SA approval</button></form><p><a href='/?case=2'>Back</a></p></div>";
        }
        break;
    }
    case 3: {   // Student Assistant desk
        if (isPost) {
            string action = param(req, "action");
            int idx = findRoomIndex(param(req, "roomNo"));
            time_t now = time(0);
            int out = -1, due = -1;   // booking with key out / booking that can claim now
            for (size_t i = 0; i < bookings.size(); i++) {
                if (bookings[i].room != idx) continue;
                if (bookings[i].keyOut) out = i;
                else if (bookings[i].start <= now) due = i;
            }
            if (param(req, "pin") != SA_PIN) alert = alertBox(false, "Wrong SA PIN.");
            else if (action == "reject") {
                string sn = upperStr(param(req, "studentNo"));
                alert = alertBox(false, "No pending booking for that student number.");
                for (size_t i = 0; i < bookings.size(); i++)
                    if (bookings[i].studentNo == sn && !bookings[i].keyOut) {
                        bookings.erase(bookings.begin() + i);
                        alert = alertBox(true, "Booking rejected.");
                        break;
                    }
            }
            else if (action == "approve") {
                string sn = upperStr(param(req, "studentNo"));
                alert = alertBox(false, "No booking waiting for approval for that student number.");
                for (Booking& b : bookings)
                    if (b.studentNo == sn && !b.approved) {
                        b.approved = true; b.approvedAt = time(0);
                        alert = alertBox(true, "Approved. The student has 15 minutes from the start time or this approval to claim the key.");
                    }
            }
            else if (idx == -1) alert = alertBox(false, "Room not found.");
            else if (action == "give") {
                if (out != -1) alert = alertBox(false, "The key for this room has not been returned.");
                else if (due == -1) alert = alertBox(false, "No booking can claim this key right now.");
                else if (!bookings[due].approved)
                    alert = alertBox(false, "Approve this booking first.");
                else if (!req.has_param("idOk"))
                    alert = alertBox(false, "Collect " + to_string(requiredIds(bookings[due].studentNo)) + " ID(s) before giving the key.");
                else { bookings[due].keyOut = true; bookings[due].keyTime = time(0); alert = alertBox(true, "Key released."); }
            } else if (action == "return") {
                if (out == -1) alert = alertBox(false, "This room is not checked out.");
                else if (!req.has_param("formOk")) alert = alertBox(false, "The GForm must be answered before the ID is returned.");
                else {
                    string msg = "Key returned. Give back the ID.", sn = bookings[out].studentNo;
                    if (req.has_param("violation")) {
                        violators.insert(sn);
                        ofstream file(VIOLATION_FILE, ios::app);
                        file << sn << "\n";
                        if (!file) msg += " Warning: the violation was not saved to file.";
                        msg += " This student now needs " + to_string(requiredIds(sn)) + " IDs next time.";
                    }
                    if (!saveHistory(bookings[out], req.has_param("violation")))
                        msg += " Warning: history not saved. Close roomsense_history.csv in Excel.";
                    bookings.erase(bookings.begin() + out);
                    alert = alertBox(true, msg);
                }
            }
            releaseExpired();
        }
        body << "<div class='card'><h2>Bookings</h2><table><tr><th>Room</th><th>Schedule</th><th>Group</th><th>Student No.</th><th>IDs</th><th>Status</th><th>Action</th></tr>";
        for (const Booking& b : bookings) {
            body << "<tr><td>" << rooms[b.room].roomNo << "</td><td>" << schedule(b) << "</td><td>" << htmlEscape(b.group)
                 << "</td><td>" << htmlEscape(b.studentNo) << "</td><td>" << requiredIds(b.studentNo) << "</td><td>"
                 << (b.keyOut ? (time(0) > b.end ? "OVERDUE" : "Key out")
                     : (b.approved ? "Approved, claim " : "For approval, claim ") + claimWindow(b)) << (!b.keyOut && time(0) >= b.start ? timer(b) : string()) << "</td><td>";
            bool needApproval = !b.approved;
            if (b.keyOut && b.proof.empty()) body << "No GForm screenshot yet";
            else if (b.keyOut) body << "<a href='/proof?roomNo=" << rooms[b.room].roomNo << "' target='_blank'>View GForm screenshot</a>";
            else if (!needApproval && time(0) < b.start) body << "Not yet time to give the key";
            else {
                body << "<form method='POST' action='/?case=3'><input type='hidden' name='action' value='"
                     << (needApproval ? "approve" : "give") << "'><input type='hidden' name='roomNo' value='" << rooms[b.room].roomNo
                     << "'><input type='hidden' name='studentNo' value='" << htmlEscape(b.studentNo)
                     << "'><input type='password' name='pin' placeholder='SA PIN' size='6' required> ";
                if (!needApproval) body << "<label><input type='checkbox' name='idOk' required> ID collected</label>";
                body << "<button style='margin-top:4px'>" << (needApproval ? "Approve" : "Give Key") << "</button></form>";
            }
            body << "</td></tr>";
        }
        body << "</table></div>"
                "<div class='card'><h2>Reject a Booking</h2><form method='POST' action='/?case=3'><input type='hidden' name='action' value='reject'>"
                "<label>Student Number</label><input type='text' name='studentNo' required>"
                "<label>SA PIN</label><input type='password' name='pin' required><br><button>Reject</button></form></div>"
                "<div class='card'><h2>Return Key</h2><p>Check the student's GForm submission before returning the ID.</p>"
                "<form method='POST' action='/?case=3'><input type='hidden' name='action' value='return'>"
                "<label>Room Number</label><input type='text' name='roomNo' required>"
                "<label>SA PIN</label><input type='password' name='pin' required>"
                "<label><input type='checkbox' name='formOk'> I checked the screenshot and the GForm was answered</label>"
                "<label><input type='checkbox' name='violation'> There is an issue or violation</label><button>Return Key</button></form></div>";
        break;
    }
    case 4: {   // Analytics and crowd advisory
        int avail = 0;
        stringstream floorsOut;
        for (int f = 1; f <= 4; f++) {
            int open = 0;
            for (const Room& r : rooms) if (r.floor == f && r.status == 'A') open++;
            avail += open;
            floorsOut << "<tr><td>Floor " << f << "</td><td>" << open << " of 3 available</td><td>"
                      << (3 - open) * 100 / 3 << "% occupied</td></tr>";
        }
        double rate = (MAX_ROOMS - avail) * 100.0 / MAX_ROOMS;
        string advice;
        if (rate >= 85) {
            for (const Room& r : rooms) if (r.status == 'A') advice += " " + r.roomNo;
            advice = "CONGESTION ALERT (85% or higher). " + (advice.empty() ? string("No CEA rooms are free; try another building.")
                                                                            : "Open rooms:" + advice);
        } else advice = "Building status normal.";
        alert = alertBox(rate < 85, advice);
        body << "<div class='card'><h2>Analytics</h2><p>" << summaryText() << "</p><p>Estimated search time saved: ~"
             << avail * 7 << " mins</p><table>" << floorsOut.str() << "</table></div>";
        break;
    }
    case 5: {   // Violations: these students must give 2 IDs
        if (isPost) {
            string sn = upperStr(param(req, "studentNo")), action = param(req, "action");
            if (param(req, "pin") != SA_PIN) alert = alertBox(false, "Wrong SA PIN.");
            else if (!validStudentNo(sn))
                alert = alertBox(false, "Enter a valid student number.");
            else {
                multiset<string> updated = violators;
                if (action == "remove" && !updated.count(sn)) alert = alertBox(false, "That student has no violation.");
                else {
                    if (action == "remove") updated.erase(updated.find(sn));   // one at a time
                    else updated.insert(sn);
                    ofstream file(VIOLATION_FILE, ios::trunc);
                    for (const string& v : updated) file << v << "\n";
                    file.flush();
                    if (file) violators = updated;
                    alert = alertBox(bool(file), file ? "Violation list updated." : "Unable to save the violation list.");
                }
            }
        }
        body << "<div class='card'><h2>Violations</h2><p>Each violation adds 1 more required ID when borrowing a room key.</p>"
                "<table><tr><th>Student Number</th><th>Violations</th><th>IDs Required</th></tr>";
        for (auto it = violators.begin(); it != violators.end(); it = violators.upper_bound(*it))
            body << "<tr><td>" << htmlEscape(*it) << "</td><td>" << violators.count(*it) << "</td><td>" << requiredIds(*it) << "</td></tr>";
        if (violators.empty()) body << "<tr><td colspan='3'>No violations recorded.</td></tr>";
        body << "</table></div><div class='card'><h2>Add or Remove</h2><form method='POST' action='/?case=5'>"
                "<label>Action</label><select name='action'><option value='add'>Add violation</option><option value='remove'>Remove violation</option></select>"
                "<label>Student Number</label><input type='text' name='studentNo' required>"
                "<label>SA PIN</label><input type='password' name='pin' required><br><button>Save</button></form></div>";
        break;
    }
    case 6: {   // Report and save
        if (isPost) {
            bool ok = saveLogs();
            alert = alertBox(ok, ok ? "Saved to roomsense_report.txt and roomsense_log.csv."
                                    : "Unable to save. Close Excel and try again.");
        }
        body << "<div class='card'><h2>Report</h2><form method='POST' action='/?case=6'><button>Export Logs</button></form><p>" << summaryText() << "</p>"
                "<table><tr><th>Room</th><th>Name</th><th>Status</th><th>Group</th></tr>";
        for (const Room& r : rooms)
            body << "<tr><td>" << r.roomNo << "</td><td>" << r.roomName << "</td><td>" << statusText(r.status)
                 << "</td><td>" << htmlEscape(r.occupant) << "</td></tr>";
        body << "</table></div>";
        break;
    }
    case 7:
        if (isPost) {
            shouldExit = param(req, "pin") == SA_PIN;
            if (!shouldExit) alert = alertBox(false, "Wrong SA PIN.");
        }
        if (shouldExit) body << "<div class='card'><h2>Server stopped. Thank you!</h2></div>";
        else body << "<div class='card'><h2>Exit System</h2><form method='POST' action='/?case=7'>"
                     "<label>SA PIN</label><input type='password' name='pin' required><br><button>Shut down</button></form></div>";
        break;
    default:
        choice = 1;
        alert = alertBox(false, "Invalid menu choice.");
    }
    return renderLayout(admin, choice, body.str(), alert);
}

// ================= MAIN =================
int main() {
    initializeRooms();
    httplib::Server studentSite, adminSite;

    auto handle = [&](bool admin, const httplib::Request& req, httplib::Response& res) {
        lock_guard<mutex> lock(roomsMutex);
        releaseExpired();
        string c = param(req, "case");
        int choice = c.empty() ? (admin ? 3 : 2) : isDigits(c) ? stoi(c) : -1;
        if (!allowed(admin, choice)) choice = -1;   // admin pages are blocked on the student site
        bool shouldExit = false;
        string newToken;
        res.set_content(processMenuCase(admin, choice, req, req.method == "POST", shouldExit, newToken),
                        "text/html; charset=UTF-8");
        harden(res);
        if (!newToken.empty())
            res.set_header("Set-Cookie", "rs_token=" + newToken + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400");
        if (shouldExit) { studentSite.stop(); adminSite.stop(); }
    };
    auto student = [&](const httplib::Request& q, httplib::Response& r) { handle(false, q, r); };
    auto sa = [&](const httplib::Request& q, httplib::Response& r) { handle(true, q, r); };
    studentSite.Get("/", student);
    studentSite.Post("/", student);
    adminSite.Get("/", sa);
    adminSite.Post("/", sa);

    // Admin lock: only accept requests addressed to localhost:8081.
    // A tunnel (Cloudflare, ngrok) forwards the public host name, so it is refused even if
    // someone tunnels port 8081 by mistake. A mismatched Origin (another website trying to
    // post to the admin page from the host PC's browser) is refused too.
    adminSite.set_pre_routing_handler([](const httplib::Request& req, httplib::Response& res) {
        string host = req.get_header_value("Host");
        string origin = req.get_header_value("Origin");
        bool hostOk = host == "localhost:8081" || host == "127.0.0.1:8081";
        bool originOk = origin.empty() || origin == "http://localhost:8081" || origin == "http://127.0.0.1:8081";
        // GitHub Codespaces: the private forwarded address of port 8081 (only the codespace owner can open it)
        string cs = envOr("CODESPACE_NAME", ""), dom = envOr("GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN", "");
        if (!cs.empty() && !dom.empty()) {
            string csHost = cs + "-8081." + dom;
            if (host == csHost) hostOk = true;
            if (origin == "https://" + csHost) originOk = true;
        }
        if (hostOk && originOk) return httplib::Server::HandlerResponse::Unhandled;
        res.status = 403;
        res.set_content("Forbidden", "text/plain");
        return httplib::Server::HandlerResponse::Handled;
    });

    studentSite.set_payload_max_length(8 * 1024 * 1024);   // 8 MB upload limit
    studentSite.Post("/upload", [&](const httplib::Request& q, httplib::Response& res) {
        lock_guard<mutex> lock(roomsMutex);
        releaseExpired();
        string sn = upperStr(trimStr(q.form.get_field("studentNo")));
        string token = cookieValue(q, "rs_token");
        string data = q.form.get_file("shot").content, type;
        if (data.compare(0, 4, "\x89PNG") == 0) type = "image/png";
        else if (data.compare(0, 3, "\xFF\xD8\xFF") == 0) type = "image/jpeg";

        string msg = alertBox(false, "Upload a PNG or JPG screenshot.");
        if (!type.empty()) {
            msg = alertBox(false, "No key is checked out under that student number for this device.");
            for (Booking& b : bookings) {
                // The booking's secret cookie must match, so nobody can upload for someone else
                if (!b.keyOut || b.studentNo != sn || token.empty() || b.token != token) continue;
                b.proof = data; b.proofType = type;
                // Same file name for the same booking, so re-uploads replace the old file
                string name = "gform_room" + rooms[b.room].roomNo + "_" + to_string((long long)b.keyTime)
                            + (type == "image/png" ? ".png" : ".jpg");
                ofstream file(name, ios::binary);
                file.write(data.data(), data.size());
                file.flush();
                msg = file ? alertBox(true, "Screenshot sent to the SA. Return the key to get your ID back.")
                           : alertBox(true, "Screenshot sent to the SA (it could not be saved to disk). Return the key to get your ID back.");
                break;
            }
        }
        res.set_content(renderLayout(false, 2, "<div class='card'><a href='/?case=2'><button>Back to Start</button></a></div>", msg),
                        "text/html; charset=UTF-8");
        harden(res);
    });
    adminSite.Get("/proof", [&](const httplib::Request& q, httplib::Response& res) {
        lock_guard<mutex> lock(roomsMutex);
        for (const Booking& b : bookings)
            if (b.keyOut && !b.proof.empty() && rooms[b.room].roomNo == param(q, "roomNo")) {
                res.set_content(b.proof, b.proofType);
                harden(res);
                return;
            }
        res.status = 404;
    });

    // Student: open to the same Wi-Fi. Admin: this computer only.
    if (!studentSite.bind_to_port("0.0.0.0", 8080) || !adminSite.bind_to_port("127.0.0.1", 8081)) {
        cout << "Unable to start. Port 8080 or 8081 may be in use.\n";
        return 1;
    }
    cout << "Student site: http://localhost:8080   (share this one, e.g. through a tunnel)\n"
         << "Admin site  : http://localhost:8081   (this computer only)\n";
    if (SA_PIN == "1234")
        cout << "WARNING: the SA PIN is still the default (1234). Set the ROOMSENSE_PIN environment variable.\n";
    cout << "\nThe server is running. Close this window (or press Ctrl+C) to stop it.\n";

#ifdef _WIN32
    // The console stays open by default so the server is easy to see and to stop.
    // To run it hidden in the background instead, set ROOMSENSE_HIDE=1 before starting.
    // (A hidden copy keeps running and locks the .exe, so rebuilding fails until it is ended.)
    if (envOr("ROOMSENSE_HIDE", "0") == "1") FreeConsole();
#endif

    thread adminThread([&] { adminSite.listen_after_bind(); });
    studentSite.listen_after_bind();
    adminThread.join();
    return 0;
}
