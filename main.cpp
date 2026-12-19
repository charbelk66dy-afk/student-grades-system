#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <ctime>
#include <iomanip>
#include <algorithm>
#include <functional>
#include <cstdint>
#ifdef _WIN32
#include <conio.h>   // _getch on Windows
#else
#include <termios.h>
#include <unistd.h>
// Portable _getch for Linux/macOS: read one key without echo
static int _getch() {
    termios oldt, newt;
    tcgetattr(STDIN_FILENO, &oldt);
    newt = oldt;
    newt.c_lflag &= ~(ICANON | ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    int ch = getchar();
    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    return ch == '\n' ? '\r' : (ch == 127 ? '\b' : ch);
}
#endif
#include <limits>
#include <cctype>

using namespace std;

const string USERS_FILE = "users.txt";
const string COURSES_FILE = "courses.txt";
const string GRADES_FILE = "grades.txt";

// Passing threshold for course statistics
const double PASS_GRADE = 60.0;

// ===================== STRUCTURES =====================

struct User {
    int ID;
    string firstName;
    string lastName;
    string password; // hashed
    string email;
    string phone;
    string role;     // "Administrator", "Student", "Instructor"
};

struct Course {
    string courseCode;
    string courseName;
    string instructorIDs; // comma-separated instructor IDs as text
};

struct Grade {
    string courseCode;
    int studentID;
    int instructorID;
    double grade;
};

// ===================== UTILITY FUNCTIONS =====================

// ---- SHA-256 (FIPS 180-4), implemented from scratch, no external library ----
static string sha256(const string& input) {
    static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
    uint32_t h[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                      0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    auto rotr = [](uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };

    // Padding: append 0x80, zeros, then the 64-bit message length in bits
    vector<uint8_t> msg(input.begin(), input.end());
    uint64_t bitLen = (uint64_t)msg.size() * 8;
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0);
    for (int i = 7; i >= 0; --i) msg.push_back((uint8_t)(bitLen >> (i * 8)));

    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (uint32_t)msg[off + 4 * i] << 24 | (uint32_t)msg[off + 4 * i + 1] << 16 |
                   (uint32_t)msg[off + 4 * i + 2] << 8 | (uint32_t)msg[off + 4 * i + 3];
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    ostringstream out;
    for (uint32_t v : h) out << hex << setw(8) << setfill('0') << v;
    return out.str();
}

string hashPassword(const string& password) {
    return sha256(password);
}

// Format a grade/average with 2 decimals (e.g. 87.00)
string fmt2(double v) {
    ostringstream os;
    os << fixed << setprecision(2) << v;
    return os.str();
}

string getHiddenPassword() {
    string password;
    char ch;
    while ((ch = _getch()) != '\r') { // Enter key
        if (ch == '\b') { // Backspace
            if (!password.empty()) {
                cout << "\b \b";
                password.pop_back();
            }
        }
        else {
            cout << '*';
            password += ch;
        }
    }
    cout << endl;
    return password;
}

bool validatePassword(const string& password) {
    if (password.length() < 8) return false;
    bool hasDigit = false, hasAlpha = false, hasSpecial = false;
    for (char c : password) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (isdigit(uc)) hasDigit = true;
        else if (isalpha(uc)) hasAlpha = true;
        else hasSpecial = true;
    }
    return hasDigit && hasAlpha && hasSpecial;
}

bool validateEmail(const string& email) {
    return email.find('@') != string::npos;
}

bool validatePhone(const string& phone) {
    // +961XXXXXXXX only
    if (phone.rfind("+961", 0) != 0) return false;
    if (phone.length() != 12) return false;
    for (size_t i = 4; i < phone.length(); ++i) {
        if (!isdigit(static_cast<unsigned char>(phone[i]))) return false;
    }
    return true;
}

int generateUserID() {
    ifstream file(USERS_FILE);
    if (!file.is_open()) return 1000;

    string line;
    int lastID = 1000;
    while (getline(file, line)) {
        stringstream ss(line);
        string idStr;
        getline(ss, idStr, '\t');
        if (!idStr.empty()) {
            lastID = stoi(idStr);
        }
    }
    return lastID + 1;
}

// Helper trim
string trim(const string& s) {
    size_t start = s.find_first_not_of(" \t");
    if (start == string::npos) return "";
    size_t end = s.find_last_not_of(" \t");
    return s.substr(start, end - start + 1);
}

// Case-insensitive helpers
string toUpperStr(const string& s) {
    string r = s;
    for (char& c : r) c = static_cast<char>(toupper((unsigned char)c));
    return r;
}
bool equalsIgnoreCase(const string& a, const string& b) {
    return toUpperStr(a) == toUpperStr(b);
}

// substring contains, case-insensitive
bool containsIgnoreCase(const string& text, const string& pattern) {
    string t = toUpperStr(text);
    string p = toUpperStr(pattern);
    return t.find(p) != string::npos;
}

// ===================== LOAD / SAVE =====================

vector<User> loadUsers() {
    vector<User> users;
    ifstream file(USERS_FILE);
    if (!file.is_open()) return users;

    string line;
    while (getline(file, line)) {
        if (line.empty()) continue;
        stringstream ss(line);
        User u;
        string idStr;
        getline(ss, idStr, '\t');
        if (idStr.empty()) continue;
        u.ID = stoi(idStr);
        getline(ss, u.firstName, '\t');
        getline(ss, u.lastName, '\t');
        getline(ss, u.password, '\t');
        getline(ss, u.email, '\t');
        getline(ss, u.phone, '\t');
        getline(ss, u.role);
        users.push_back(u);
    }
    return users;
}

void saveUsers(const vector<User>& users) {
    ofstream file(USERS_FILE);
    for (const auto& u : users) {
        file << u.ID << '\t' << u.firstName << '\t' << u.lastName << '\t'
            << u.password << '\t' << u.email << '\t' << u.phone << '\t'
            << u.role << "\n";
    }
}

vector<Course> loadCourses() {
    vector<Course> courses;
    ifstream file(COURSES_FILE);
    if (!file.is_open()) return courses;

    string line;
    while (getline(file, line)) {
        if (line.empty()) continue;
        stringstream ss(line);
        Course c;
        getline(ss, c.courseCode, '\t');
        getline(ss, c.courseName, '\t');
        getline(ss, c.instructorIDs);
        if (!c.courseCode.empty()) courses.push_back(c);
    }
    return courses;
}

void saveCourses(const vector<Course>& courses) {
    ofstream file(COURSES_FILE);
    for (const auto& c : courses) {
        file << c.courseCode << '\t' << c.courseName << '\t'
            << c.instructorIDs << "\n";
    }
}

// GRADES FORMAT: studentID=1040 | course=MATH201 | instructor=2001 | grade=78
vector<Grade> loadGrades() {
    vector<Grade> grades;
    ifstream file(GRADES_FILE);
    if (!file.is_open()) return grades;

    string line;
    while (getline(file, line)) {
        if (line.empty()) continue;
        Grade g;
        bool okS = false, okC = false, okI = false, okG = false;

        stringstream ss(line);
        string part;
        while (getline(ss, part, '|')) {
            part = trim(part);
            if (part.empty()) continue;

            size_t eqPos = part.find('=');
            if (eqPos == string::npos) continue;

            string key = trim(part.substr(0, eqPos));
            string value = trim(part.substr(eqPos + 1));

            if (key == "studentID") { g.studentID = stoi(value); okS = true; }
            else if (key == "course") { g.courseCode = value; okC = true; }
            else if (key == "instructor") { g.instructorID = stoi(value); okI = true; }
            else if (key == "grade") { g.grade = stod(value); okG = true; }
        }

        if (okS && okC && okI && okG) grades.push_back(g);
    }
    return grades;
}

void saveGrades(const vector<Grade>& grades) {
    ofstream file(GRADES_FILE);
    for (const auto& g : grades) {
        file << "studentID=" << g.studentID
            << " | course=" << g.courseCode
            << " | instructor=" << g.instructorID
            << " | grade=" << g.grade << "\n";
    }
}

// ===================== HELPERS =====================

bool isInstructorIDValid(int id) {
    for (const auto& u : loadUsers())
        if (u.ID == id && equalsIgnoreCase(u.role, "Instructor")) return true;
    return false;
}

bool isStudentIDValid(int id) {
    for (const auto& u : loadUsers())
        if (u.ID == id && equalsIgnoreCase(u.role, "Student")) return true;
    return false;
}

int countInstructorsInSystem() {
    int c = 0;
    for (const auto& u : loadUsers())
        if (equalsIgnoreCase(u.role, "Instructor")) c++;
    return c;
}

Course* findCourseByCode(vector<Course>& courses, const string& code) {
    for (auto& c : courses)
        if (equalsIgnoreCase(c.courseCode, code)) return &c;
    return nullptr;
}

string getCourseName(const vector<Course>& courses, const string& code) {
    for (const auto& c : courses)
        if (equalsIgnoreCase(c.courseCode, code)) return c.courseName;
    return "Unknown";
}

void printHeader2Cols(const string& a, const string& b) {
    cout << string(45, '=') << "\n";
    cout << left << setw(12) << a << " | " << setw(30) << b << "\n";
    cout << string(45, '-') << "\n";
}

void printHeader3Cols(const string& a, const string& b, const string& c,
    int w1 = 12, int w2 = 30, int w3 = 15) {
    int total = w1 + w2 + w3 + 6;
    cout << string(total, '=') << "\n";
    cout << left << setw(w1) << a << " | "
        << setw(w2) << b << " | "
        << setw(w3) << c << "\n";
    cout << string(total, '-') << "\n";
}

void showAllStudentsTable() {
    auto users = loadUsers();
    printHeader3Cols("Student ID", "First Name", "Last Name", 12, 15, 15);
    bool any = false;
    for (auto& u : users) {
        if (equalsIgnoreCase(u.role, "Student")) {
            any = true;
            cout << left << setw(12) << u.ID << " | "
                << setw(15) << u.firstName << " | "
                << setw(15) << u.lastName << "\n";
        }
    }
    cout << string(12 + 3 + 15 + 3 + 15, '-') << "\n";
    if (!any) cout << "No students found.\n";
}

// NEW: show all instructors in a table
void showAllInstructorsTable() {
    auto users = loadUsers();
    printHeader3Cols("ID", "First Name", "Last Name", 12, 15, 15);
    bool any = false;
    for (auto& u : users) {
        if (equalsIgnoreCase(u.role, "Instructor")) {
            any = true;
            cout << left << setw(12) << u.ID << " | "
                << setw(15) << u.firstName << " | "
                << setw(15) << u.lastName << "\n";
        }
    }
    cout << string(12 + 3 + 15 + 3 + 15, '-') << "\n";
    if (!any) cout << "No instructors found.\n";
}

// ===================== PDF WRITER =====================

void writeSimplePdf(const string& filename, const string& title, const vector<string>& lines) {
    ofstream pdf(filename, ios::binary);
    if (!pdf.is_open()) {
        cerr << "Error opening PDF file for writing.\n";
        return;
    }

    vector<long> offsets;
    auto write = [&](const string& s) {
        long pos = pdf.tellp();
        pdf << s;
        return pos;
        };

    // Write PDF header
    pdf << "%PDF-1.4\n";

    // 1: Catalog
    offsets.push_back(write("1 0 obj\n"
        "<< /Type /Catalog /Pages 2 0 R >>\n"
        "endobj\n"));

    // 2: Pages
    offsets.push_back(write("2 0 obj\n"
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>\n"
        "endobj\n"));

    // Build page stream content
    stringstream content;
    int y = 750;
    content << "BT /F1 18 Tf 50 " << y << " Td (" << title << ") Tj ET\n";
    y -= 30;

    for (auto& line : lines) {
        content << "BT /F1 12 Tf 50 " << y << " Td (" << line << ") Tj ET\n";
        y -= 20;
        if (y < 40) break;
    }

    string pageStream = content.str();

    // 3: Page object
    offsets.push_back(write("3 0 obj\n"
        "<< /Type /Page "
        "/Parent 2 0 R "
        "/MediaBox [0 0 612 792] "
        "/Contents 4 0 R "
        "/Resources << /Font << /F1 5 0 R >> >> >>\n"
        "endobj\n"));

    // 4: Content stream
    {
        long pos = pdf.tellp();
        offsets.push_back(pos);
        pdf << "4 0 obj\n<< /Length " << pageStream.size()
            << " >>\nstream\n"
            << pageStream
            << "endstream\nendobj\n";
    }

    // 5: Font
    offsets.push_back(write("5 0 obj\n"
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\n"
        "endobj\n"));

    // Build xref
    long xrefPos = pdf.tellp();
    pdf << "xref\n0 6\n";
    pdf << "0000000000 65535 f \n";
    for (auto off : offsets) {
        pdf << setw(10) << setfill('0') << off << " 00000 n \n";
    }

    // Trailer
    pdf << "trailer\n<< /Size 6 /Root 1 0 R >>\n"
        << "startxref\n" << xrefPos << "\n%%EOF";

    pdf.close();
}

// ===================== REGISTER =====================

User registerUser() {
    User u;

    bool firstUser = false;
    {
        ifstream f(USERS_FILE);
        firstUser = !f.is_open() || f.peek() == EOF;
    }

    u.ID = generateUserID();

    cout << "Enter first name: ";
    cin >> u.firstName;
    cout << "Enter last name: ";
    cin >> u.lastName;

    while (true) {
        cout << "Enter email: ";
        cin >> u.email;
        if (!validateEmail(u.email)) {
            cout << "Invalid email.\n";
            continue;
        }
        bool exists = false;
        for (auto& us : loadUsers())
            if (us.email == u.email) exists = true;
        if (exists) {
            cout << "Email already exists.\n";
            continue;
        }
        break;
    }

    string pw;
    cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

    while (true) {
        cout << "Enter password (>=8 chars, must contain letters, digits, and special characters): ";
        getline(cin, pw);

        pw = trim(pw); // remove spaces

        if (!validatePassword(pw)) {
            cout << "Invalid password! It must contain letters, digits and special characters.\n";
            continue;
        }
        break;
    }

    u.password = hashPassword(pw);



    do {
        cout << "Enter phone (+961XXXXXXXX): ";
        cin >> u.phone;
        if (!validatePhone(u.phone))
            cout << "Invalid phone.\n";
    } while (!validatePhone(u.phone));

    if (firstUser) {
        cout << "First user → ADMIN.\n";
        u.role = "Administrator";
    }
    else {
        char r;
        while (true) {
            cout << "Role? (s=Student, i=Instructor): ";

            string temp;
            cin >> temp;          // read the full input
            r = tolower(temp[0]); // use only first character

            if (r == 's' || r == 'i')
                break;

            cout << "Invalid role. Please enter 's' for Student or 'i' for Instructor.\n";
        }

        u.role = (r == 's') ? "Student" : "Instructor";
    }



    ofstream f(USERS_FILE, ios::app);
    f << u.ID << "\t" << u.firstName << "\t" << u.lastName << "\t"
        << u.password << "\t" << u.email << "\t" << u.phone << "\t"
        << u.role << "\n";

    cout << "Account created.\n";
    return u;
}

// ===================== LOGIN =====================

User loginUser() {
    User u;
    string email, pw;
    while (true) {
        cout << "Email (x to exit): ";
        cin >> email;
        cin.ignore(numeric_limits<streamsize>::max(), '\n'); // drop the leftover Enter
        if (email == "x" || email == "X") exit(0);

        cout << "Password: ";
        pw = getHiddenPassword();
        string h = hashPassword(pw);

        for (auto& x : loadUsers()) {
            if (x.email == email && x.password == h)
                return x;
        }
        cout << "Invalid login.\n";
    }
}

// ===================== SEARCH HELPERS (ADMIN + INSTRUCTOR) =====================

void adminSearchStudents() {
    auto users = loadUsers();
    bool anyStudent = false;
    for (auto& u : users)
        if (equalsIgnoreCase(u.role, "Student"))
            anyStudent = true;

    if (!anyStudent) {
        cout << "No students in the system.\n";
        return;
    }

    cout << "\n=== ADMIN: SEARCH STUDENTS ===\n";
    cout << "Enter part of first name, last name, or ID: ";
    string query;
    getline(cin, query);
    query = trim(query);

    if (query.empty()) {
        cout << "Empty search. Cancelled.\n";
        return;
    }

    printHeader3Cols("Student ID", "First Name", "Last Name", 12, 15, 15);
    bool found = false;

    for (auto& u : users) {
        if (!equalsIgnoreCase(u.role, "Student")) continue;

        string idStr = to_string(u.ID);
        if (containsIgnoreCase(u.firstName, query) ||
            containsIgnoreCase(u.lastName, query) ||
            idStr.find(query) != string::npos)
        {
            found = true;
            cout << left << setw(12) << u.ID << " | "
                << setw(15) << u.firstName << " | "
                << setw(15) << u.lastName << "\n";
        }
    }

    cout << string(12 + 3 + 15 + 3 + 15, '-') << "\n";
    if (!found) {
        cout << "No matching students found.\n";
    }
}

void adminSearchCourses() {
    auto courses = loadCourses();
    if (courses.empty()) {
        cout << "No courses in the system.\n";
        return;
    }

    cout << "\n=== ADMIN: SEARCH COURSES ===\n";
    cout << "Enter part of course code or name: ";
    string query;
    getline(cin, query);
    query = trim(query);

    if (query.empty()) {
        cout << "Empty search. Cancelled.\n";
        return;
    }

    printHeader3Cols("Code", "Name", "Instructors", 12, 30, 15);
    bool found = false;

    for (auto& c : courses) {
        if (containsIgnoreCase(c.courseCode, query) ||
            containsIgnoreCase(c.courseName, query))
        {
            found = true;
            cout << left << setw(12) << c.courseCode << " | "
                << setw(30) << c.courseName << " | "
                << setw(15) << c.instructorIDs << "\n";
        }
    }

    cout << string(12 + 3 + 30 + 3 + 15, '-') << "\n";
    if (!found) {
        cout << "No matching courses found.\n";
    }
}

// For instructor: search students within *their* courses
void instructorSearchStudentsInMyCourses(const User& instructor) {
    auto allCourses = loadCourses();
    vector<Course> myCourses;

    // Collect instructor's courses
    for (auto& c : allCourses) {
        string ids = c.instructorIDs;
        stringstream ss(ids);
        string part;
        while (getline(ss, part, ',')) {
            part = trim(part);
            if (!part.empty() && stoi(part) == instructor.ID) {
                myCourses.push_back(c);
                break;
            }
        }
    }

    if (myCourses.empty()) {
        cout << "You are not assigned to any course.\n";
        return;
    }

    cout << "\n=== Your Courses ===\n";
    printHeader2Cols("Code", "Name");
    for (auto& c : myCourses) {
        cout << left << setw(12) << c.courseCode << " | "
            << setw(30) << c.courseName << "\n";
    }
    cout << string(12 + 3 + 30, '-') << "\n";

    cout << "Enter course code to search in: ";
    string codeInput;
    getline(cin, codeInput);

    bool teaches = false;
    string canonicalCode;
    for (auto& c : myCourses) {
        if (equalsIgnoreCase(c.courseCode, codeInput)) {
            teaches = true;
            canonicalCode = c.courseCode;
            break;
        }
    }

    if (!teaches) {
        cout << "You do not teach this course.\n";
        return;
    }

    auto grades = loadGrades();
    auto users = loadUsers();

    cout << "Enter part of student name or ID: ";
    string query;
    getline(cin, query);
    query = trim(query);

    if (query.empty()) {
        cout << "Empty search. Cancelled.\n";
        return;
    }

    cout << "\n=== Search Results in " << canonicalCode << " ===\n";
    printHeader3Cols("Student ID", "Student Name", "Grade", 12, 30, 8);

    bool found = false;

    for (auto& g : grades) {
        if (!equalsIgnoreCase(g.courseCode, canonicalCode)) continue;
        if (g.instructorID != instructor.ID) continue;

        // find user
        string name = "";
        string idStr = to_string(g.studentID);
        User stu;
        bool haveUser = false;
        for (auto& u : users) {
            if (u.ID == g.studentID && equalsIgnoreCase(u.role, "Student")) {
                stu = u;
                name = u.firstName + " " + u.lastName;
                haveUser = true;
                break;
            }
        }

        if (!haveUser) continue;

        if (containsIgnoreCase(stu.firstName, query) ||
            containsIgnoreCase(stu.lastName, query) ||
            containsIgnoreCase(name, query) ||
            idStr.find(query) != string::npos)
        {
            found = true;
            cout << left << setw(12) << g.studentID << " | "
                << setw(30) << name << " | "
                << setw(8) << g.grade << "\n";
        }
    }

    cout << string(12 + 3 + 30 + 3 + 8, '-') << "\n";
    if (!found) {
        cout << "No matching students found in this course.\n";
    }
}

// ===================== ADMIN MENU =====================

void adminMenu(const User& admin) {
    (void)admin; // not used, but kept for future
    int ch;
    do {
        cout << "\n=== ADMIN MENU ===\n";
        cout << "1. Add Course\n";
        cout << "2. Remove Course\n";
        cout << "3. Modify Course\n";
        cout << "4. Generate Course Statistics PDF\n";
        cout << "5. Search (Students / Courses)\n";
        cout << "0. Logout\n> ";
        cin >> ch;
        cin.ignore(9999, '\n');

        // ADD COURSE
        if (ch == 1) {
            auto courses = loadCourses();
            Course c;
            cout << "Enter course code: ";
            getline(cin, c.courseCode);

            if (findCourseByCode(courses, c.courseCode)) {
                cout << "Course already exists.\n"; continue;
            }

            cout << "Enter name: ";
            getline(cin, c.courseName);

            int tot = countInstructorsInSystem();
            if (tot == 0) {
                cout << "No instructors exist.\n"; continue;
            }

            int n;
            while (true) {
                cout << "How many instructors? (1-" << tot << ", 0 cancel): ";
                cin >> n; cin.ignore(9999, '\n');
                if (n == 0) break;
                if (n >= 1 && n <= tot) break;
                cout << "Invalid.\n";
            }
            if (n == 0) continue;

            cout << "\n=== AVAILABLE INSTRUCTORS ===\n";
            showAllInstructorsTable();

            string ids = "";
            vector<int> chosen;
            bool cancel = false;

            for (int i = 0; i < n; i++) {
                while (true) {
                    cout << "Instructor ID #" << i + 1 << " (x cancel): ";
                    string s; cin >> s;
                    if (s == "x" || s == "X") { cancel = true; break; }
                    bool num = true;
                    for (char cch : s) if (!isdigit((unsigned char)cch)) num = false;
                    if (!num) { cout << "Enter number.\n"; continue; }
                    int id = stoi(s);

                    if (!isInstructorIDValid(id)) {
                        cout << "Invalid instructor.\n"; continue;
                    }
                    if (find(chosen.begin(), chosen.end(), id) != chosen.end()) {
                        cout << "Duplicate.\n"; continue;
                    }
                    chosen.push_back(id);
                    ids += to_string(id);
                    if (i < n - 1) ids += ",";
                    break;
                }
                if (cancel) break;
            }
            if (cancel) continue;

            c.instructorIDs = ids;
            courses.push_back(c);
            saveCourses(courses);
            cout << "Course added.\n";
        }

        // REMOVE COURSE
        else if (ch == 2) {
            auto cs = loadCourses();
            if (cs.empty()) { cout << "No courses.\n"; continue; }
            printHeader3Cols("Code", "Name", "Instructors", 12, 30, 15);
            for (auto& c : cs) {
                cout << left << setw(12) << c.courseCode << " | " << setw(30) << c.courseName << " | " << setw(15) << c.instructorIDs << "\n";
            }
            cout << string(12 + 3 + 30 + 3 + 15, '-') << "\n";

            cout << "Code to remove: ";
            string code; getline(cin, code);

            size_t before = cs.size();
            cs.erase(remove_if(cs.begin(), cs.end(), [&](auto& c) {return equalsIgnoreCase(c.courseCode, code); }), cs.end());
            if (cs.size() == before) { cout << "Not found.\n"; continue; }

            saveCourses(cs);

            auto gs = loadGrades();
            gs.erase(remove_if(gs.begin(), gs.end(), [&](auto& g) {return equalsIgnoreCase(g.courseCode, code); }), gs.end());
            saveGrades(gs);

            cout << "Course removed.\n";
        }

        // MODIFY COURSE
        else if (ch == 3) {
            auto cs = loadCourses();
            if (cs.empty()) { cout << "No courses.\n"; continue; }

            printHeader3Cols("Code", "Name", "Instructors", 12, 30, 15);
            for (auto& c : cs)
                cout << left << setw(12) << c.courseCode << " | " << setw(30) << c.courseName << " | " << setw(15) << c.instructorIDs << "\n";
            cout << string(12 + 3 + 30 + 3 + 15, '-') << "\n";

            cout << "Code to modify: ";
            string code; getline(cin, code);
            Course* c = findCourseByCode(cs, code);
            if (!c) { cout << "Not found.\n"; continue; }

            int m;
            do {
                cout << "Modify: 1-Name 2-Instructors 0-Back: ";
                cin >> m; cin.ignore(9999, '\n');
                if (m == 1) {
                    cout << "New name: ";
                    getline(cin, c->courseName);
                }
                else if (m == 2) {
                    int tot = countInstructorsInSystem();
                    if (tot == 0) { cout << "None exist.\n"; continue; }

                    int n;
                    while (true) {
                        cout << "How many instructors? (1-" << tot << ", 0 cancel): ";
                        cin >> n; cin.ignore(9999, '\n');
                        if (n == 0) break;
                        if (n >= 1 && n <= tot) break;
                    }
                    if (n == 0) continue;

                    cout << "\n=== AVAILABLE INSTRUCTORS ===\n";
                    showAllInstructorsTable();

                    vector<int> chosen;
                    string ids = "";
                    bool cancel = false;

                    for (int i = 0; i < n; i++) {
                        while (true) {
                            cout << "Instructor ID #" << i + 1 << " (x cancel): ";
                            string s; cin >> s;
                            if (s == "x" || s == "X") { cancel = true; break; }
                            bool num = true;
                            for (char ch2 : s) if (!isdigit((unsigned char)ch2)) num = false;
                            if (!num) { cout << "Enter number.\n"; continue; }
                            int id = stoi(s);
                            if (!isInstructorIDValid(id)) { cout << "Invalid.\n"; continue; }
                            if (find(chosen.begin(), chosen.end(), id) != chosen.end()) {
                                cout << "Duplicate.\n"; continue;
                            }
                            chosen.push_back(id);
                            ids += to_string(id);
                            if (i < n - 1) ids += ",";
                            break;
                        }
                        if (cancel) break;
                    }

                    if (!cancel) c->instructorIDs = ids;
                }
            } while (m != 0);

            saveCourses(cs);
            cout << "Updated.\n";
        }

        // COURSE STATS PDF
        else if (ch == 4) {
            auto cs = loadCourses();
            if (cs.empty()) { cout << "No courses.\n"; continue; }

            printHeader3Cols("Code", "Name", "Instructors", 12, 30, 15);
            for (auto& cc : cs)
                cout << left << setw(12) << cc.courseCode << " | " << setw(30) << cc.courseName << " | " << setw(15) << cc.instructorIDs << "\n";
            cout << string(12 + 3 + 30 + 3 + 15, '-') << "\n";

            cout << "Enter course code: ";
            string code; getline(cin, code);
            Course* c = findCourseByCode(cs, code);
            if (!c) { cout << "Not found.\n"; continue; }

            auto gs = loadGrades();
            vector<Grade> cg;
            for (auto& g : gs)
                if (equalsIgnoreCase(g.courseCode, code))
                    cg.push_back(g);

            if (cg.empty()) { cout << "No grades.\n"; continue; }

            auto us = loadUsers();
            printHeader3Cols("Student ID", "Student Name", "Grade", 12, 30, 8);
            for (auto& g : cg) {
                string name = "";
                for (auto& u : us)
                    if (u.ID == g.studentID) name = u.firstName + " " + u.lastName;
                cout << left << setw(12) << g.studentID << " | " << setw(30) << name << " | " << setw(8) << g.grade << "\n";
            }
            cout << string(12 + 3 + 30 + 3 + 8, '-') << "\n";

            int pass = 0, fail = 0;
            double sum = 0, minG = 101, maxG = -1;
            for (auto& g : cg) {
                sum += g.grade;
                if (g.grade >= PASS_GRADE) pass++; else fail++;
                minG = min(minG, g.grade);
                maxG = max(maxG, g.grade);
            }
            double avg = sum / cg.size();

            cout << "Passed: " << pass << "\nFailed: " << fail << "\nAverage: " << avg << "\n";
            cout << "Highest: " << maxG << "\nLowest: " << minG << "\n";

            vector<string> lines;
            lines.push_back("Course: " + c->courseName + " (" + c->courseCode + ")");
            lines.push_back("Students: " + to_string(cg.size()));
            lines.push_back("Passed: " + to_string(pass));
            lines.push_back("Failed: " + to_string(fail));
            lines.push_back("Average: " + fmt2(avg));
            lines.push_back("Highest: " + fmt2(maxG));
            lines.push_back("Lowest: " + fmt2(minG));

            writeSimplePdf("course_" + c->courseCode + "_stats.pdf", "Course Statistics", lines);
            cout << "PDF generated.\n";
        }

        // SEARCH MENU (BONUS)
        else if (ch == 5) {
            int sch;
            do {
                cout << "\n=== ADMIN SEARCH MENU ===\n";
                cout << "1. Search Students\n";
                cout << "2. Search Courses\n";
                cout << "0. Back\n> ";
                cin >> sch;
                cin.ignore(9999, '\n');

                if (sch == 1) {
                    adminSearchStudents();
                }
                else if (sch == 2) {
                    adminSearchCourses();
                }

            } while (sch != 0);
        }

    } while (ch != 0);
}

// ===================== INSTRUCTOR MENU =====================

void instructorMenu(const User& instructor) {
    int ch;
    do {
        cout << "\n=== INSTRUCTOR MENU ===\n";
        cout << "1. Add grade\n";
        cout << "2. Modify grade\n";
        cout << "3. Search student in my courses\n";
        cout << "0. Logout\n> ";
        cin >> ch;
        cin.ignore(9999, '\n');

        // ADD GRADE
        if (ch == 1) {
            auto courses = loadCourses();
            vector<Course> my;

            // Find instructor's courses
            for (auto& c : courses) {
                string ids = c.instructorIDs;
                stringstream ss(ids);
                string part;
                while (getline(ss, part, ',')) {
                    part = trim(part);
                    if (!part.empty() && stoi(part) == instructor.ID) {
                        my.push_back(c);
                        break;
                    }
                }
            }

            if (my.empty()) {
                cout << "You are not assigned to any course.\n";
                continue;
            }

            cout << "\n=== Your Courses ===\n";
            printHeader2Cols("Code", "Name");
            for (auto& c : my)
                cout << left << setw(12) << c.courseCode << " | " << setw(30) << c.courseName << "\n";
            cout << string(12 + 3 + 30, '-') << "\n";

            cout << "Enter course code: ";
            string input; getline(cin, input);

            bool teaches = false;
            string courseCodeClean;
            for (auto& c : my)
                if (equalsIgnoreCase(c.courseCode, input)) {
                    teaches = true;
                    courseCodeClean = c.courseCode;
                }

            if (!teaches) {
                cout << "You do not teach this course.\n";
                continue;
            }

            // Show ALL students
            cout << "\n=== ALL STUDENTS ===\n";
            showAllStudentsTable();

            int id;
            while (true) {
                cout << "Enter student ID: ";
                if (!(cin >> id)) {
                    cin.clear(); cin.ignore(9999, '\n');
                    cout << "Enter number.\n"; continue;
                }
                cin.ignore(9999, '\n');
                break;
            }

            if (!isStudentIDValid(id)) {
                cout << "Invalid student.\n"; continue;
            }

            double gval;
            while (true) {
                cout << "Enter grade (0-100): ";
                if (!(cin >> gval)) {
                    cin.clear(); cin.ignore(9999, '\n');
                    cout << "Enter number.\n"; continue;
                }
                cin.ignore(9999, '\n');
                if (gval < 0 || gval>100) {
                    cout << "Must be 0-100.\n"; continue;
                }
                break;
            }

            auto gs = loadGrades();
            bool exists = false;
            for (auto& g : gs)
                if (g.studentID == id &&
                    equalsIgnoreCase(g.courseCode, courseCodeClean) &&
                    g.instructorID == instructor.ID)
                    exists = true;

            if (exists) {
                cout << "Grade already exists — use Modify.\n";
                continue;
            }

            gs.push_back({ courseCodeClean,id,instructor.ID,gval });
            saveGrades(gs);

            cout << "Grade added.\n";
        }

        // MODIFY GRADE
        else if (ch == 2) {
            auto courses = loadCourses();
            vector<Course> my;

            for (auto& c : courses) {
                string ids = c.instructorIDs;
                stringstream ss(ids);
                string part;
                while (getline(ss, part, ',')) {
                    part = trim(part);
                    if (!part.empty() && stoi(part) == instructor.ID) {
                        my.push_back(c);
                        break;
                    }
                }
            }

            if (my.empty()) {
                cout << "You do not teach any courses.\n";
                continue;
            }

            cout << "\n=== Your Courses ===\n";
            printHeader2Cols("Code", "Name");
            for (auto& c : my)
                cout << left << setw(12) << c.courseCode << " | " << setw(30) << c.courseName << "\n";
            cout << string(12 + 3 + 30, '-') << "\n";

            cout << "Enter course code: ";
            string input; getline(cin, input);

            bool teaches = false;
            string courseCodeClean;
            for (auto& c : my)
                if (equalsIgnoreCase(c.courseCode, input)) {
                    teaches = true;
                    courseCodeClean = c.courseCode;
                }

            if (!teaches) {
                cout << "You do not teach this course.\n";
                continue;
            }

            auto gs = loadGrades();
            auto users = loadUsers();

            cout << "\n=== Students With Grades in " << courseCodeClean << " ===\n";
            printHeader3Cols("Student ID", "Student Name", "Grade", 12, 30, 8);

            bool any = false;
            for (auto& g : gs) {
                if (equalsIgnoreCase(g.courseCode, courseCodeClean) && g.instructorID == instructor.ID) {
                    any = true;
                    string name = "";
                    for (auto& u : users) if (u.ID == g.studentID) name = u.firstName + " " + u.lastName;
                    cout << left << setw(12) << g.studentID << " | "
                        << setw(30) << name << " | " << setw(8) << g.grade << "\n";
                }
            }
            cout << string(12 + 3 + 30 + 3 + 8, '-') << "\n";

            if (!any) {
                cout << "No grades yet.\n";
                continue;
            }

            int id;
            while (true) {
                cout << "Enter student ID to modify: ";
                if (!(cin >> id)) {
                    cin.clear(); cin.ignore(9999, '\n');
                    cout << "Enter number.\n"; continue;
                }
                cin.ignore(9999, '\n');
                break;
            }

            bool found = false;
            for (auto& g : gs) {
                if (g.studentID == id &&
                    equalsIgnoreCase(g.courseCode, courseCodeClean) &&
                    g.instructorID == instructor.ID) {

                    found = true;
                    double ng;
                    while (true) {
                        cout << "New grade (0-100): ";
                        if (!(cin >> ng)) {
                            cin.clear(); cin.ignore(9999, '\n');
                            cout << "Enter number.\n"; continue;
                        }
                        cin.ignore(9999, '\n');
                        if (ng < 0 || ng>100) { cout << "0-100 only.\n"; continue; }
                        break;
                    }
                    g.grade = ng;
                    saveGrades(gs);
                    cout << "Grade updated.\n";
                }
            }

            if (!found) cout << "Grade not found.\n";
        }

        // SEARCH STUDENT IN MY COURSES
        else if (ch == 3) {
            instructorSearchStudentsInMyCourses(instructor);
        }

    } while (ch != 0);
}

// ===================== STUDENT MENU =====================

void studentMenu(const User& student) {
    int ch;
    do {
        cout << "\n=== STUDENT MENU ===\n";
        cout << "1. Get grade for a course\n";
        cout << "2. Generate PDF of all grades\n";
        cout << "0. Logout\n> ";

        cin >> ch;
        cin.ignore(9999, '\n');

        // GET GRADE
        if (ch == 1) {

            // Show all available courses
            auto all = loadCourses();
            cout << "\n=== Available Courses ===\n";
            printHeader2Cols("Code", "Name");
            for (auto& c : all)
                cout << left << setw(12) << c.courseCode << " | " << setw(30) << c.courseName << "\n";
            cout << string(12 + 3 + 30, '-') << "\n";

            cout << "Enter course code: ";
            string code; getline(cin, code);

            auto gs = loadGrades();
            auto cs = loadCourses();
            bool found = false;

            for (auto& g : gs) {
                if (g.studentID == student.ID && equalsIgnoreCase(g.courseCode, code)) {
                    string name = getCourseName(cs, g.courseCode);
                    cout << "Your grade in " << name << " (" << g.courseCode << ") = " << g.grade << "\n";
                    found = true;
                }
            }

            if (!found) {
                cout << "No grade found for this course.\n";
            }
        }

        // PDF REPORT
        else if (ch == 2) {

            auto gs = loadGrades();
            vector<Grade> mine;
            for (auto& g : gs)
                if (g.studentID == student.ID)
                    mine.push_back(g);

            if (mine.empty()) {
                cout << "No grades yet.\n"; continue;
            }

            auto cs = loadCourses();
            sort(mine.begin(), mine.end(), [&](auto& a, auto& b) {
                return getCourseName(cs, a.courseCode) < getCourseName(cs, b.courseCode);
                });

            double sum = 0;
            vector<string> lines;
            lines.push_back("Student: " + student.firstName + " " + student.lastName +
                " (ID: " + to_string(student.ID) + ")");
            lines.push_back("");

            cout << "\n=== Your Grades ===\n";
            printHeader3Cols("Code", "Course Name", "Grade", 12, 30, 8);

            for (auto& g : mine) {
                string name = getCourseName(cs, g.courseCode);
                cout << left << setw(12) << g.courseCode << " | " << setw(30) << name << " | " << setw(8) << g.grade << "\n";
                lines.push_back(name + " (" + g.courseCode + ") : " + fmt2(g.grade));
                sum += g.grade;
            }

            cout << string(12 + 3 + 30 + 3 + 8, '-') << "\n";
            double avg = sum / mine.size();
            cout << "Overall average: " << avg << "\n";

            lines.push_back("");
            lines.push_back("Overall average: " + fmt2(avg));

            writeSimplePdf("student_" + to_string(student.ID) + "_report.pdf",
                "Student Grade Report", lines);
            cout << "PDF generated.\n";
        }

    } while (ch != 0);
}

// ===================== MAIN =====================

int main() {
    cout << fixed << setprecision(2);

    while (true) {

        cout << "Welcome to the Student Grades Management System!\n";
        cout << "Do you already have an account? (y/n or x to exit): ";

        string input;
        getline(cin, input);
        if (input.empty()) continue;

        char c = tolower(input[0]);

        if (c == 'x') {
            cout << "Goodbye!\n";
            break;
        }

        if (c != 'y' && c != 'n') {
            cout << "Invalid choice.\n";
            continue;
        }

        User current;

        if (c == 'n') {
            current = registerUser();
            cout << "Please login now.\n";
        }

        // Login (always required)
        current = loginUser();

        // Route based on role
        if (equalsIgnoreCase(current.role, "Administrator"))
            adminMenu(current);

        else if (equalsIgnoreCase(current.role, "Instructor"))
            instructorMenu(current);

        else if (equalsIgnoreCase(current.role, "Student"))
            studentMenu(current);

        else
            cout << "Unknown role.\n";

        cout << "\nDo you want to login with another account? (y/n): ";
        string again;
        getline(cin, again);
        if (again.empty() || tolower(again[0]) != 'y') break;
    }

    return 0;
}
