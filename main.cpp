#include <bits/stdc++.h>
using namespace std;

// ================= LOG STRUCTURE =================

struct Log {
    int time;
    string ip;
    string username;
    string status;
};

// ================= ALERT STRUCTURE =================

struct Alert {
    int id;
    string ip;
    string username;
    int failures;
    int score;
    bool resolved;

    bool operator<(const Alert& other) const {
        return score < other.score;
    }
};

// ================= AVL TREE =================

class AVLTree {
    struct Node {
        string ip;
        int score;
        int height;
        Node* left;
        Node* right;

        Node(string address, int s) {
            ip = address;
            score = s;
            height = 1;
            left = right = nullptr;
        }
    };

    Node* root = nullptr;

    int height(Node* n) {
        return n ? n->height : 0;
    }

    int balance(Node* n) {
        return n ? height(n->left) - height(n->right) : 0;
    }

    Node* rightRotate(Node* y) {
        Node* x = y->left;
        Node* t = x->right;

        x->right = y;
        y->left = t;

        y->height = 1 + max(height(y->left), height(y->right));
        x->height = 1 + max(height(x->left), height(x->right));

        return x;
    }

    Node* leftRotate(Node* x) {
        Node* y = x->right;
        Node* t = y->left;

        y->left = x;
        x->right = t;

        x->height = 1 + max(height(x->left), height(x->right));
        y->height = 1 + max(height(y->left), height(y->right));

        return y;
    }

    Node* insertNode(Node* node, string ip, int score) {
        if (!node)
            return new Node(ip, score);

        if (ip < node->ip)
            node->left = insertNode(node->left, ip, score);
        else if (ip > node->ip)
            node->right = insertNode(node->right, ip, score);
        else {
            node->score = max(node->score, score);
            return node;
        }

        node->height = 1 + max(height(node->left), height(node->right));

        int b = balance(node);

        if (b > 1 && ip < node->left->ip)
            return rightRotate(node);

        if (b < -1 && ip > node->right->ip)
            return leftRotate(node);

        if (b > 1 && ip > node->left->ip) {
            node->left = leftRotate(node->left);
            return rightRotate(node);
        }

        if (b < -1 && ip < node->right->ip) {
            node->right = rightRotate(node->right);
            return leftRotate(node);
        }

        return node;
    }

    Node* searchNode(Node* node, string ip) {
        if (!node || node->ip == ip)
            return node;

        if (ip < node->ip)
            return searchNode(node->left, ip);

        return searchNode(node->right, ip);
    }

    void displayNode(Node* node) {
        if (!node) return;

        displayNode(node->left);

        cout << left << setw(20) << node->ip
             << " Threat Score: " << node->score << endl;

        displayNode(node->right);
    }

    void destroy(Node* node) {
        if (!node) return;
        destroy(node->left);
        destroy(node->right);
        delete node;
    }

public:
    ~AVLTree() {
        destroy(root);
    }

    void insert(string ip, int score) {
        root = insertNode(root, ip, score);
    }

    void search(string ip) {
        Node* result = searchNode(root, ip);

        if (result)
            cout << "IP Found! Threat Score: " << result->score << endl;
        else
            cout << "IP not found in threat index.\n";
    }

    void display() {
        cout << "\n========== AVL THREAT INDEX ==========\n";

        if (!root) {
            cout << "No threat records available.\n";
            return;
        }

        displayNode(root);
    }
};

// ================= CYBERSHIELD SYSTEM =================

class CyberShield {

private:
    queue<Log> pendingLogs;

    // Hash tables
    unordered_map<string, int> failedCount;
    unordered_map<string, int> successfulCount;

    // Sliding window
    unordered_map<string, deque<int>> failedTimes;

    // Doubly linked event history
    list<Log> history;

    // Stack for recent operations
    stack<string> operations;

    // Max heap for alerts
    priority_queue<Alert> alertHeap;

    // Store all incidents
    vector<Alert> alerts;

    // AVL Tree
    AVLTree threatTree;

    int nextAlertId = 1;
    int totalProcessed = 0;

    // Avoid creating repeated active alerts for the same IP
    unordered_map<string, int> activeAlert;

public:

    // ================= CSV FILE HANDLING =================

    void createSampleFile() {
        ofstream file("logs.csv");

        if (!file) {
            cout << "Unable to create CSV file.\n";
            return;
        }

        file << "time,ip,username,status\n";

        file << "1,192.168.1.10,user1,SUCCESS\n";
        file << "2,192.168.1.20,user2,FAIL\n";
        file << "3,192.168.1.20,user2,FAIL\n";
        file << "4,192.168.1.20,user2,FAIL\n";
        file << "5,192.168.1.30,user3,SUCCESS\n";
        file << "6,192.168.1.20,user2,FAIL\n";
        file << "7,192.168.1.40,user4,FAIL\n";
        file << "8,192.168.1.40,user4,SUCCESS\n";
        file << "9,192.168.1.50,user5,FAIL\n";
        file << "10,192.168.1.50,user5,FAIL\n";
        file << "11,192.168.1.50,user5,FAIL\n";

        file.close();

        cout << "\nSample logs.csv created successfully!\n";
    }

    void loadCSV() {
        ifstream file("logs.csv");

        if (!file) {
            cout << "\nlogs.csv not found. Create the sample file first.\n";
            return;
        }

        string line;

        getline(file, line); // Skip header

        int count = 0;

        while (getline(file, line)) {
            stringstream ss(line);

            string time, ip, username, status;

            if (!getline(ss, time, ',') ||
                !getline(ss, ip, ',') ||
                !getline(ss, username, ',') ||
                !getline(ss, status, ',')) {
                continue;
            }

            try {
                Log log;
                log.time = stoi(time);
                log.ip = ip;
                log.username = username;
                log.status = status;

                pendingLogs.push(log);
                count++;
            }
            catch (...) {
                cout << "Skipping invalid CSV record.\n";
            }
        }

        file.close();

        cout << "\n" << count << " log records loaded successfully!\n";
    }

    // ================= ADD NEW LOG =================

    void addLog() {
        Log log;

        cout << "\nEnter timestamp (minutes): ";
        cin >> log.time;

        cout << "Enter IP address: ";
        cin >> log.ip;

        cout << "Enter username: ";
        cin >> log.username;

        cout << "Enter status (SUCCESS/FAIL): ";
        cin >> log.status;

        transform(log.status.begin(), log.status.end(),
                  log.status.begin(), ::toupper);

        if (log.time < 0 ||
            (log.status != "SUCCESS" && log.status != "FAIL")) {
            cout << "Invalid log details.\n";
            return;
        }

        pendingLogs.push(log);

        ofstream file("logs.csv", ios::app);

        if (file)
            file << log.time << "," << log.ip << ","
                 << log.username << "," << log.status << "\n";

        operations.push("Added log for IP " + log.ip);

        cout << "\nLog added successfully!\n";
    }

    // ================= THREAT DETECTION =================

    void detectThreat(Log log) {

        if (log.status == "SUCCESS") {
            successfulCount[log.ip]++;
            return;
        }

        failedCount[log.ip]++;

        failedTimes[log.ip].push_back(log.time);

        // Five-minute sliding window
        while (!failedTimes[log.ip].empty() &&
               log.time - failedTimes[log.ip].front() > 5) {

            failedTimes[log.ip].pop_front();
        }

        int failures = failedTimes[log.ip].size();

        // Three or more failures within five minutes
        if (failures >= 3) {

            int score = failures * 10;

            if (failures >= 5)
                score += 20;

            cout << "\n!!! SECURITY THREAT DETECTED !!!\n";
            cout << "IP Address: " << log.ip << endl;
            cout << "Username: " << log.username << endl;
            cout << "Failed Attempts: " << failures << endl;
            cout << "Threat Score: " << score << endl;

            // Update AVL tree
            threatTree.insert(log.ip, score);

            // Update existing active incident
            if (activeAlert.count(log.ip)) {

                int id = activeAlert[log.ip];

                for (auto& a : alerts) {
                    if (a.id == id && !a.resolved) {
                        a.failures = failures;
                        a.score = score;
                        a.username = log.username;

                        alertHeap.push(a);
                        break;
                    }
                }
            }

            // Create a new incident
            else {
                Alert a;

                a.id = nextAlertId++;
                a.ip = log.ip;
                a.username = log.username;
                a.failures = failures;
                a.score = score;
                a.resolved = false;

                alerts.push_back(a);
                alertHeap.push(a);

                activeAlert[log.ip] = a.id;
            }
        }
    }

    // ================= PROCESS LOGS =================

    void processLogs() {

        if (pendingLogs.empty()) {
            cout << "\nNo pending logs to process.\n";
            return;
        }

        int count = 0;

        while (!pendingLogs.empty()) {

            Log log = pendingLogs.front();
            pendingLogs.pop();

            history.push_back(log);

            detectThreat(log);

            totalProcessed++;
            count++;
        }

        operations.push("Processed " + to_string(count) + " logs");

        cout << "\n" << count << " log records processed successfully!\n";
    }

    // ================= DASHBOARD =================

    void dashboard() {

        int totalAlerts = 0;
        int resolved = 0;
        int critical = 0;
        int medium = 0;
        int low = 0;

        for (auto a : alerts) {

            if (a.resolved) {
                resolved++;
                continue;
            }

            totalAlerts++;

            if (a.score >= 70)
                critical++;
            else if (a.score >= 40)
                medium++;
            else
                low++;
        }

        cout << "\n========================================\n";
        cout << "          CYBERSHIELD DASHBOARD\n";
        cout << "========================================\n";

        cout << "Total Logs Processed : " << totalProcessed << endl;
        cout << "Pending Logs         : " << pendingLogs.size() << endl;
        cout << "Unique IP Addresses  : " << failedCount.size() + successfulCount.size() << endl;
        cout << "Active Incidents     : " << totalAlerts << endl;
        cout << "Resolved Incidents   : " << resolved << endl;

        cout << "\nThreat Classification:\n";
        cout << "Critical : " << critical << endl;
        cout << "Medium   : " << medium << endl;
        cout << "Low      : " << low << endl;

        cout << "========================================\n";
    }

    // ================= DISPLAY ALERTS =================

    void showAlerts() {

        cout << "\n========== SECURITY ALERTS ==========\n";

        priority_queue<Alert> temp = alertHeap;

        bool found = false;

        while (!temp.empty()) {

            Alert a = temp.top();
            temp.pop();

            if (a.resolved)
                continue;

            // Ignore outdated heap entries
            bool current = false;

            for (const auto& actual : alerts) {
                if (actual.id == a.id &&
                    !actual.resolved &&
                    actual.score == a.score) {
                    current = true;
                    break;
                }
            }

            if (!current)
                continue;

            found = true;

            cout << "\nAlert ID: " << a.id;
            cout << "\nIP Address: " << a.ip;
            cout << "\nUsername: " << a.username;
            cout << "\nFailed Attempts: " << a.failures;
            cout << "\nThreat Score: " << a.score;
            cout << "\nStatus: ACTIVE\n";
        }

        if (!found)
            cout << "No active security alerts.\n";
    }

    // ================= RESOLVE INCIDENT =================

    void resolveAlert() {

        int id;

        cout << "\nEnter Alert ID to resolve: ";
        cin >> id;

        for (auto& a : alerts) {

            if (a.id == id && !a.resolved) {

                a.resolved = true;

                if (activeAlert[a.ip] == id)
                    activeAlert.erase(a.ip);

                operations.push("Resolved alert " + to_string(id));

                cout << "\nAlert " << id << " resolved successfully!\n";
                return;
            }
        }

        cout << "\nActive alert not found.\n";
    }

    // ================= SEARCH IP =================

    void searchIP() {

        string ip;

        cout << "\nEnter IP address to search: ";
        cin >> ip;

        cout << "\n========== IP SEARCH RESULTS ==========\n";

        cout << "Total Failed Logins: "
             << failedCount[ip] << endl;

        cout << "Total Successful Logins: "
             << successfulCount[ip] << endl;

        cout << "\nThreat Index:\n";
        threatTree.search(ip);
    }

    // ================= EVENT HISTORY =================

    void showHistory() {

        cout << "\n========== EVENT HISTORY ==========\n";

        if (history.empty()) {
            cout << "No event history available.\n";
            return;
        }

        for (const auto& log : history) {

            cout << "Time: " << log.time
                 << " | IP: " << log.ip
                 << " | Username: " << log.username
                 << " | Status: " << log.status << endl;
        }
    }

    // ================= STATISTICS =================

    void showStatistics() {

        cout << "\n========== LOGIN STATISTICS ==========\n";

        cout << "\nFailed Login Attempts:\n";

        for (auto entry : failedCount) {
            cout << entry.first << " : "
                 << entry.second << endl;
        }

        cout << "\nSuccessful Login Attempts:\n";

        for (auto entry : successfulCount) {
            cout << entry.first << " : "
                 << entry.second << endl;
        }
    }

    // ================= AVL TREE =================

    void showAVL() {
        threatTree.display();
    }

    // ================= STACK =================

    void showOperations() {

        cout << "\n========== RECENT OPERATIONS ==========\n";

        if (operations.empty()) {
            cout << "No operations available.\n";
            return;
        }

        stack<string> temp = operations;

        while (!temp.empty()) {
            cout << temp.top() << endl;
            temp.pop();
        }
    }

    // ================= EXPORT REPORT =================

    void exportReport() {

        ofstream file("security_report.txt");

        if (!file) {
            cout << "Unable to create report.\n";
            return;
        }

        file << "====================================\n";
        file << "       CYBERSHIELD SECURITY REPORT\n";
        file << "====================================\n";

        file << "Total Logs Processed: "
             << totalProcessed << "\n\n";

        file << "SECURITY INCIDENTS\n";

        for (auto a : alerts) {

            file << "\nAlert ID: " << a.id;
            file << "\nIP Address: " << a.ip;
            file << "\nUsername: " << a.username;
            file << "\nThreat Score: " << a.score;
            file << "\nFailed Attempts: " << a.failures;
            file << "\nStatus: "
                 << (a.resolved ? "RESOLVED" : "ACTIVE");
            file << "\n";
        }

        file.close();

        cout << "\nSecurity report exported to security_report.txt\n";
    }
};

// ================= MAIN FUNCTION =================

int main() {

    CyberShield system;

    int choice;

    do {

        cout << "\n\n";
        cout << "========================================\n";
        cout << "          CYBERSHIELD SYSTEM\n";
        cout << " Advanced Threat Detection & Management\n";
        cout << "========================================\n";

        cout << "1. Create Sample CSV File\n";
        cout << "2. Load Logs from CSV\n";
        cout << "3. Add New Log\n";
        cout << "4. Process Pending Logs\n";
        cout << "5. View Security Dashboard\n";
        cout << "6. View Security Alerts\n";
        cout << "7. Resolve Security Incident\n";
        cout << "8. Search IP Address\n";
        cout << "9. View Event History\n";
        cout << "10. View Login Statistics\n";
        cout << "11. View AVL Threat Index\n";
        cout << "12. View Recent Operations\n";
        cout << "13. Export Security Report\n";
        cout << "0. Exit\n";

        cout << "\nEnter your choice: ";

        if (!(cin >> choice)) {
            cout << "Invalid input. Please enter a number.\n";
            break;
        }

        switch (choice) {

            case 1:
                system.createSampleFile();
                break;

            case 2:
                system.loadCSV();
                break;

            case 3:
                system.addLog();
                break;

            case 4:
                system.processLogs();
                break;

            case 5:
                system.dashboard();
                break;

            case 6:
                system.showAlerts();
                break;

            case 7:
                system.resolveAlert();
                break;

            case 8:
                system.searchIP();
                break;

            case 9:
                system.showHistory();
                break;

            case 10:
                system.showStatistics();
                break;

            case 11:
                system.showAVL();
                break;

            case 12:
                system.showOperations();
                break;

            case 13:
                system.exportReport();
                break;

            case 0:
                cout << "\nThank you for using CyberShield!\n";
                break;

            default:
                cout << "\nInvalid choice. Try again.\n";
        }

    } while (choice != 0);

    return 0;
}
