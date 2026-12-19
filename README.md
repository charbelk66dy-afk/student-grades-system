# Student Grades Management System

A console application in **C++17** for managing university grades, with three user roles, password hashing and PDF reports. It uses only the C++ standard library: **SHA-256 and the PDF writer are both implemented from scratch**.

Built for the Programming II course in Computer and Communications Engineering.

## Features

**Accounts**

- Register and log in. Passwords are hidden while typed and stored as **SHA-256** hashes.
- Password strength check (8+ characters with letters, numbers and symbols), plus email and phone format checks.
- User IDs are generated automatically.

**Administrator**

- Add, edit and remove courses, with duplicate checks
- Assign instructors to courses
- Search students and courses
- Generate a **course statistics PDF**: students, passed/failed, average, highest and lowest grade

**Instructor**

- Add and update grades for students in their own courses
- Search the students in their courses

**Student**

- Look up a grade for a course
- Generate a **personal grade report PDF**, sorted by course name, with an overall average

## How it works

| Part | Approach |
|---|---|
| Storage | Plain text files (`users.txt`, `courses.txt`, `grades.txt`), loaded into `struct`s and `std::vector`s |
| Password hashing | Own SHA-256 implementation (FIPS 180-4), checked against the standard test vectors |
| PDF reports | Own minimal PDF 1.4 writer that builds the objects, page content stream, cross-reference table and trailer byte by byte |
| Hidden password input | `_getch` on Windows, `termios` on Linux/macOS |

## Sample output

Reports in [`sample-reports/`](sample-reports):

```
Student Grade Report
Student: Maya Khoury (ID: 1004)
Communication Systems (CCE320) : 84.00
Databases (CSC250) : 88.00
Programming II (CSC210) : 91.00
Signals and Systems (CCE301) : 78.00
Technical English (ENG201) : 80.00
Overall average: 84.20
```

## Build and run

**Windows (Visual Studio):** create an empty C++ project, add `main.cpp`, set the working directory to this folder, and run.

**Any platform (g++ or clang):**
```bash
g++ -std=c++17 -O2 -o student_grades main.cpp
./student_grades
```

**CMake:**
```bash
cmake -B build && cmake --build build
./build/student_grades
```

Run it from this folder so it finds the data files.

## Demo accounts

All demo accounts use the password `Demo@1234`.

| Role | Email |
|---|---|
| Administrator | admin@demo.edu |
| Instructor | n.haddad@demo.edu |
| Student | maya@demo.edu |

The included data is fictional.
