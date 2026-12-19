
// ==========================================
// MOBILE NAVIGATION
// ==========================================

const menuToggle = document.getElementById("menuToggle");
const topNavigation = document.getElementById("topNavigation");

if (menuToggle && topNavigation) {
    menuToggle.addEventListener("click", () => {
        const isOpen = topNavigation.classList.toggle("open");
        menuToggle.setAttribute("aria-expanded", String(isOpen));
    });

    topNavigation.querySelectorAll("a").forEach((link) => {
        link.addEventListener("click", () => {
            topNavigation.classList.remove("open");
            menuToggle.setAttribute("aria-expanded", "false");
        });
    });
}


// ==========================================
// CSRF PROTECTION
// ==========================================

function csrfFetch(url, options = {}) {
    const method = String(options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});

    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
        const tokenElement = document.querySelector(
            'meta[name="csrf-token"]'
        );

        const token = tokenElement ? tokenElement.content : "";

        if (!token) {
            throw new Error(
                "CSRF token is missing. Reload the page and try again."
            );
        }

        headers.set("X-CSRFToken", token);
    }

    return fetch(url, {
        ...options,
        headers
    });
}


// ==========================================
// SHARED HELPERS
// ==========================================

function formatDate(timestamp) {
    if (!timestamp) {
        return "Not available";
    }

    const date = new Date(timestamp);

    return Number.isNaN(date.getTime())
        ? String(timestamp)
        : date.toLocaleString();
}


function createCell(value, className = "") {
    const cell = document.createElement("td");

    cell.textContent =
        value === null || value === undefined || value === ""
            ? "—"
            : String(value);

    if (className) {
        cell.className = className;
    }

    return cell;
}


function showTableMessage(tableBody, columnCount, message, isError = false) {
    if (!tableBody) {
        return;
    }

    tableBody.replaceChildren();

    const row = document.createElement("tr");
    const cell = document.createElement("td");

    cell.colSpan = columnCount;
    cell.className = isError
        ? "empty-evidence history-status error"
        : "empty-evidence history-status";

    cell.textContent = message;

    row.appendChild(cell);
    tableBody.appendChild(row);
}


function createStatusLabel(status) {
    const label = document.createElement("span");
    const normalizedStatus = String(status || "UNKNOWN").toUpperCase();

    label.className = "memory-status";
    label.classList.add(normalizedStatus.toLowerCase());
    label.textContent = normalizedStatus.replaceAll("_", " ");

    return label;
}


// ==========================================
// EVIDENCE MANAGEMENT
// ==========================================

const evidenceSection = document.querySelector(".evidence-section");

if (evidenceSection) {

    const userRole = String(
        evidenceSection.dataset.role || ""
    ).trim().toUpperCase();

    const canUpload = ["ADMIN", "INVESTIGATOR"].includes(userRole);
    const canVerify = ["ADMIN", "INVESTIGATOR"].includes(userRole);

    const evidenceUploadForm =
        document.getElementById("evidenceUploadForm");

    const evidenceFileInput =
        document.getElementById("evidenceFile");

    const evidenceCaseSelect =
        document.getElementById("evidenceCaseSelect");

    const uploadButton =
        document.getElementById("uploadEvidenceButton");

    const uploadMessage =
        document.getElementById("uploadMessage");

    const evidenceTableBody =
        document.getElementById("evidenceTableBody");

    const evidenceCount =
        document.getElementById("evidenceCount");

    const refreshButton =
        document.getElementById("refreshEvidenceButton");

    const historySection =
        document.getElementById("evidenceHistorySection");

    const historyEvidenceName =
        document.getElementById("historyEvidenceName");

    const verificationHistoryBody =
        document.getElementById("verificationHistoryBody");

    const auditHistoryBody =
        document.getElementById("auditHistoryBody");

    const closeHistoryButton =
        document.getElementById("closeHistoryButton");

    const MAX_FILE_SIZE = 2 * 1024 * 1024 * 1024;


    function showMessage(element, message, type) {
        if (!element) {
            return;
        }

        element.textContent = message;
        element.className = `evidence-message visible ${type}`;
    }


    function formatFileSize(bytes) {
        if (bytes < 1024) {
            return `${bytes} B`;
        }

        if (bytes < 1024 * 1024) {
            return `${(bytes / 1024).toFixed(2)} KB`;
        }

        if (bytes < 1024 * 1024 * 1024) {
            return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
        }

        return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    }


    function createIntegrityLabel(status) {
        const label = document.createElement("span");
        const normalizedStatus =
            String(status || "NOT_CHECKED").toUpperCase();

        label.className = "integrity-label";

        if (normalizedStatus === "VERIFIED") {
            label.classList.add("verified");
        } else if (
            normalizedStatus === "COMPROMISED" ||
            normalizedStatus === "MISSING"
        ) {
            label.classList.add(normalizedStatus.toLowerCase());
        }

        label.textContent = normalizedStatus.replaceAll("_", " ");

        return label;
    }


    // ==========================================
    // LOAD CASES AVAILABLE FOR UPLOAD
    // ==========================================

    async function loadEvidenceUploadCases() {
        if (!canUpload || !evidenceCaseSelect) {
            return;
        }

        evidenceCaseSelect.disabled = true;
        evidenceCaseSelect.replaceChildren();

        const loadingOption = document.createElement("option");
        loadingOption.value = "";
        loadingOption.textContent = "Loading available cases...";
        evidenceCaseSelect.appendChild(loadingOption);

        try {
            const response = await fetch("/api/evidence/upload-cases");
            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(
                    data.error || "Could not load available cases."
                );
            }

            evidenceCaseSelect.replaceChildren();

            const placeholder = document.createElement("option");
            placeholder.value = "";

            placeholder.textContent = userRole === "ADMIN"
                ? "No case (ADMIN only) or select a case"
                : "Select an assigned active case";

            evidenceCaseSelect.appendChild(placeholder);

            (data.cases || []).forEach((record) => {
                const option = document.createElement("option");

                option.value = String(record.id);
                option.textContent =
                    `${record.case_number} — ${record.title} (${record.status})`;

                evidenceCaseSelect.appendChild(option);
            });

            evidenceCaseSelect.required = userRole === "INVESTIGATOR";

            if (
                userRole === "INVESTIGATOR" &&
                (!data.cases || data.cases.length === 0)
            ) {
                placeholder.textContent =
                    "No assigned active cases available";
            }

        } catch (error) {
            evidenceCaseSelect.replaceChildren();

            const errorOption = document.createElement("option");
            errorOption.value = "";
            errorOption.textContent = "Unable to load cases";

            evidenceCaseSelect.appendChild(errorOption);

            showMessage(uploadMessage, error.message, "error");

        } finally {
            evidenceCaseSelect.disabled = false;
        }
    }


    // ==========================================
    // LOAD EVIDENCE
    // ==========================================

    async function loadEvidence() {
        if (!evidenceTableBody) {
            return;
        }

        evidenceTableBody.replaceChildren();

        showTableMessage(
            evidenceTableBody,
            7,
            "Loading evidence records..."
        );

        if (evidenceCount) {
            evidenceCount.textContent = "Loading records...";
        }

        if (refreshButton) {
            refreshButton.disabled = true;
        }

        try {
            const response = await fetch("/api/evidence");
            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(
                    data.error || "Could not retrieve evidence records."
                );
            }

            evidenceTableBody.replaceChildren();

            if (evidenceCount) {
                evidenceCount.textContent =
                    `${data.count} evidence record(s) registered`;
            }

            if (!Array.isArray(data.evidence) || data.evidence.length === 0) {
                showTableMessage(
                    evidenceTableBody,
                    7,
                    "No evidence records are available."
                );

                return;
            }

            data.evidence.forEach((record) => {
                const row = document.createElement("tr");

                row.appendChild(createCell(record.id));

                const filenameCell = document.createElement("td");
                const filename = document.createElement("span");

                filename.className = "evidence-filename";
                filename.textContent = record.filename;

                filenameCell.appendChild(filename);
                row.appendChild(filenameCell);

                row.appendChild(
                    createCell(formatFileSize(record.file_size))
                );

                const hashCell = document.createElement("td");
                const hash = document.createElement("span");

                hash.className = "evidence-hash";
                hash.textContent = record.sha256_hash;

                hashCell.appendChild(hash);
                row.appendChild(hashCell);

                row.appendChild(
                    createCell(formatDate(record.uploaded_at))
                );

                const integrityCell = document.createElement("td");

                integrityCell.appendChild(
                    createIntegrityLabel(
                        record.integrity_status || "NOT_CHECKED"
                    )
                );

                row.appendChild(integrityCell);

                const actionCell = document.createElement("td");

                if (canVerify) {
                    const verifyButton = document.createElement("button");

                    verifyButton.type = "button";
                    verifyButton.className =
                        "evidence-button verify-button";
                    verifyButton.textContent = "Verify";

                    verifyButton.addEventListener("click", () => {
                        verifyEvidence(record.id, verifyButton);
                    });

                    actionCell.appendChild(verifyButton);
                }

                const historyButton = document.createElement("button");

                historyButton.type = "button";
                historyButton.className =
                    "evidence-button verify-button history-button";
                historyButton.textContent = "History";

                historyButton.addEventListener("click", () => {
                    loadEvidenceHistory(record.id, record.filename);
                });

                actionCell.appendChild(historyButton);
                row.appendChild(actionCell);

                evidenceTableBody.appendChild(row);
            });

        } catch (error) {
            showTableMessage(
                evidenceTableBody,
                7,
                error.message,
                true
            );

            if (evidenceCount) {
                evidenceCount.textContent = "Unable to load evidence";
            }

        } finally {
            if (refreshButton) {
                refreshButton.disabled = false;
            }
        }
    }


    // ==========================================
    // EVIDENCE UPLOAD
    // ==========================================

    if (evidenceUploadForm && canUpload) {
        evidenceUploadForm.addEventListener("submit", async (event) => {
            event.preventDefault();

            const selectedFile =
                evidenceFileInput?.files?.[0];

            if (!selectedFile) {
                showMessage(
                    uploadMessage,
                    "Please select a file first.",
                    "error"
                );

                return;
            }

            if (selectedFile.size > MAX_FILE_SIZE) {
                showMessage(
                    uploadMessage,
                    "The selected file exceeds the 2 GB upload limit.",
                    "error"
                );

                return;
            }

            const selectedCaseId =
                evidenceCaseSelect?.value || "";

            if (userRole === "INVESTIGATOR" && !selectedCaseId) {
                showMessage(
                    uploadMessage,
                    "Investigators must select an assigned active case.",
                    "error"
                );

                evidenceCaseSelect?.focus();
                return;
            }

            const formData = new FormData();
            formData.append("file", selectedFile);

            if (selectedCaseId) {
                formData.append("case_id", selectedCaseId);
            }

            uploadButton.disabled = true;
            uploadButton.textContent = "Uploading...";

            showMessage(
                uploadMessage,
                "Uploading and calculating SHA-256 hash. Please wait...",
                "info"
            );

            try {
                const response = await csrfFetch("/api/evidence", {
                    method: "POST",
                    body: formData
                });

                const data = await response.json();

                if (!response.ok || !data.success) {
                    throw new Error(
                        data.error || "Evidence upload failed."
                    );
                }

                showMessage(
                    uploadMessage,
                    `Successfully registered ${data.evidence.filename}. SHA-256: ${data.evidence.sha256_hash}`,
                    "success"
                );

                evidenceUploadForm.reset();

                await loadEvidence();
                await loadEvidenceUploadCases();

            } catch (error) {
                showMessage(
                    uploadMessage,
                    error.message,
                    "error"
                );

            } finally {
                uploadButton.disabled = false;
                uploadButton.textContent =
                    "Upload and Register Evidence";
            }
        });
    }


    // ==========================================
    // EVIDENCE INTEGRITY VERIFICATION
    // ==========================================

    async function verifyEvidence(evidenceId, button) {
        if (!canVerify) {
            return;
        }

        button.disabled = true;
        button.textContent = "Checking...";

        try {
            const response = await csrfFetch(
                `/api/evidence/${evidenceId}/verify`,
                { method: "POST" }
            );

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(
                    data.message ||
                    data.error ||
                    "Evidence verification failed."
                );
            }

            await loadEvidence();

            if (data.integrity === "VERIFIED") {
                showMessage(
                    uploadMessage,
                    `Evidence #${evidenceId}: VERIFIED. The original and current SHA-256 hashes match.`,
                    "success"
                );

            } else if (data.integrity === "COMPROMISED") {
                showMessage(
                    uploadMessage,
                    `Evidence #${evidenceId}: COMPROMISED. The original and current SHA-256 hashes do not match.`,
                    "error"
                );

            } else if (data.integrity === "MISSING") {
                showMessage(
                    uploadMessage,
                    `Evidence #${evidenceId}: MISSING. The stored evidence file could not be found.`,
                    "error"
                );
            }

            if (
                historySection &&
                !historySection.hidden &&
                historySection.dataset.evidenceId === String(evidenceId)
            ) {
                const currentName =
                    historyEvidenceName.dataset.filename || "Evidence";

                await loadEvidenceHistory(evidenceId, currentName);
            }

        } catch (error) {
            showMessage(uploadMessage, error.message, "error");

        } finally {
            button.disabled = false;
            button.textContent = "Verify";
        }
    }


    // ==========================================
    // VERIFICATION HISTORY
    // ==========================================

    async function loadVerificationHistory(evidenceId) {
        showTableMessage(
            verificationHistoryBody,
            6,
            "Loading verification history..."
        );

        const response = await fetch(
            `/api/evidence/${evidenceId}/verifications`
        );

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(
                data.error || "Could not retrieve verification history."
            );
        }

        verificationHistoryBody.replaceChildren();

        if (!data.verifications || data.verifications.length === 0) {
            showTableMessage(
                verificationHistoryBody,
                6,
                "No integrity verification records found."
            );

            return;
        }

        data.verifications.forEach((record) => {
            const row = document.createElement("tr");

            row.appendChild(createCell(record.id));

            const resultCell = document.createElement("td");
            resultCell.appendChild(
                createIntegrityLabel(record.integrity)
            );

            row.appendChild(resultCell);
            row.appendChild(createCell(record.actor));

            const originalHashCell = document.createElement("td");
            const originalHash = document.createElement("span");

            originalHash.className = "history-hash";
            originalHash.textContent = record.original_hash || "—";

            originalHashCell.appendChild(originalHash);
            row.appendChild(originalHashCell);

            const currentHashCell = document.createElement("td");
            const currentHash = document.createElement("span");

            currentHash.className = "history-hash";
            currentHash.textContent = record.current_hash || "—";

            currentHashCell.appendChild(currentHash);
            row.appendChild(currentHashCell);

            row.appendChild(
                createCell(formatDate(record.verified_at))
            );

            row.title = record.message || "";
            verificationHistoryBody.appendChild(row);
        });
    }


    // ==========================================
    // AUDIT TRAIL
    // ==========================================

    async function loadAuditHistory(evidenceId) {
        showTableMessage(
            auditHistoryBody,
            5,
            "Loading audit activity..."
        );

        const response = await fetch(
            `/api/evidence/${evidenceId}/audit`
        );

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(
                data.error || "Could not retrieve audit history."
            );
        }

        auditHistoryBody.replaceChildren();

        if (!data.audit || data.audit.length === 0) {
            showTableMessage(
                auditHistoryBody,
                5,
                "No audit activity recorded for this evidence."
            );

            return;
        }

        data.audit.forEach((record) => {
            const row = document.createElement("tr");

            row.appendChild(createCell(record.id));
            row.appendChild(createCell(record.action));
            row.appendChild(createCell(record.actor));
            row.appendChild(createCell(record.details));
            row.appendChild(createCell(formatDate(record.created_at)));

            auditHistoryBody.appendChild(row);
        });
    }


    // ==========================================
    // LOAD EVIDENCE HISTORY
    // ==========================================

    async function loadEvidenceHistory(evidenceId, filename) {
        historySection.hidden = false;
        historySection.dataset.evidenceId = String(evidenceId);

        historyEvidenceName.textContent =
            `Evidence #${evidenceId} — ${filename}`;

        historyEvidenceName.dataset.filename = filename;
        historySection.classList.add("history-loading");

        showTableMessage(
            verificationHistoryBody,
            6,
            "Loading verification history..."
        );

        showTableMessage(
            auditHistoryBody,
            5,
            "Loading audit activity..."
        );

        try {
            const results = await Promise.allSettled([
                loadVerificationHistory(evidenceId),
                loadAuditHistory(evidenceId)
            ]);

            if (results[0].status === "rejected") {
                showTableMessage(
                    verificationHistoryBody,
                    6,
                    results[0].reason.message,
                    true
                );
            }

            if (results[1].status === "rejected") {
                showTableMessage(
                    auditHistoryBody,
                    5,
                    results[1].reason.message,
                    true
                );
            }

            historySection.scrollIntoView({
                behavior: "smooth",
                block: "start"
            });

        } finally {
            historySection.classList.remove("history-loading");
        }
    }


    // ==========================================
    // EVENT LISTENERS
    // ==========================================

    if (closeHistoryButton) {
        closeHistoryButton.addEventListener("click", () => {
            historySection.hidden = true;
            delete historySection.dataset.evidenceId;
        });
    }

    if (refreshButton) {
        refreshButton.addEventListener("click", loadEvidence);
    }


    // ==========================================
    // INITIAL LOAD
    // ==========================================

    loadEvidence();

    if (canUpload) {
        loadEvidenceUploadCases();
    }
}


// ==========================================
// MEMORY FORENSICS
// ==========================================

const memoryAnalysisForm =
    document.getElementById("memoryAnalysisForm");

if (memoryAnalysisForm) {

    const memoryEvidenceSelect =
        document.getElementById("memoryEvidenceSelect");

    const memoryPluginSelect =
        document.getElementById("memoryPluginSelect");

    const runMemoryButton =
        document.getElementById("runMemoryAnalysisButton");

    const refreshMemoryButton =
        document.getElementById("refreshMemoryButton");

    const refreshMemoryHistoryButton =
        document.getElementById("refreshMemoryHistoryButton");

    const memoryMessage =
        document.getElementById("memoryAnalysisMessage");

    const memoryHistoryBody =
        document.getElementById("memoryHistoryBody");

    const memoryAnalysisCount =
        document.getElementById("memoryHistoryCount");

    const memoryResultSection =
        document.getElementById("memoryResultSection");

    const memoryResultStatus =
        document.getElementById("memoryResultStatus");

    const memoryResultId =
        document.getElementById("memoryResultId");

    const memoryResultEvidence =
        document.getElementById("memoryResultEvidence");

    const memoryResultPlugin =
        document.getElementById("memoryResultPlugin");

    const memoryOutput =
        document.getElementById("memoryResultOutput");

    const memoryErrorContainer =
        document.getElementById("memoryErrorContainer");

    const memoryError =
        document.getElementById("memoryResultError");


    function showMemoryMessage(message, type) {
        if (!memoryMessage) {
            return;
        }

        memoryMessage.textContent = message;
        memoryMessage.className = `memory-message visible ${type}`;
    }


    async function fetchMemoryJSON(url, options = {}) {
        const response = await csrfFetch(url, options);

        let data;

        try {
            data = await response.json();
        } catch {
            throw new Error(
                `Server returned an invalid response (${response.status}).`
            );
        }

        if (!response.ok || data.success === false) {
            throw new Error(
                data.error ||
                data.message ||
                `Request failed (${response.status}).`
            );
        }

        return data;
    }


    // ==========================================
    // LOAD REGISTERED MEMORY EVIDENCE
    // ==========================================

    async function loadMemoryEvidence() {
        memoryEvidenceSelect.disabled = true;
        memoryEvidenceSelect.replaceChildren();

        const loadingOption = document.createElement("option");
        loadingOption.value = "";
        loadingOption.textContent = "Loading evidence records...";
        memoryEvidenceSelect.appendChild(loadingOption);

        try {
            const previousSelection =
                memoryEvidenceSelect.value ||
                memoryEvidenceSelect.dataset.previousSelection ||
                "";

            const data = await fetchMemoryJSON("/api/evidence");

            memoryEvidenceSelect.replaceChildren();

            const placeholder = document.createElement("option");
            placeholder.value = "";
            placeholder.textContent =
                "Select registered memory evidence";

            memoryEvidenceSelect.appendChild(placeholder);

            const memoryExtensions = [
                ".vmem",
                ".raw",
                ".dmp",
                ".mem",
                ".lime",
                ".dump"
            ];

            const memoryRecords = (data.evidence || []).filter((record) => {
                const filename =
                    String(record.filename || "").toLowerCase();

                return memoryExtensions.some((extension) =>
                    filename.endsWith(extension)
                );
            });

            memoryRecords.forEach((record) => {
                const option = document.createElement("option");

                option.value = String(record.id);

                const integrity =
                    record.integrity_status || "NOT_CHECKED";

                option.textContent =
                    `ID ${record.id} — ${record.filename} (${integrity})`;

                option.dataset.integrity = integrity;

                memoryEvidenceSelect.appendChild(option);
            });

            if (memoryRecords.length === 0) {
                placeholder.textContent =
                    "No recognized memory evidence found";

                showMemoryMessage(
                    "Upload a memory dump through Evidence Management before running analysis.",
                    "info"
                );

            } else {
                const selectionExists = memoryRecords.some(
                    (record) => String(record.id) === previousSelection
                );

                memoryEvidenceSelect.value =
                    selectionExists ? previousSelection : "";

                memoryEvidenceSelect.dataset.previousSelection =
                    memoryEvidenceSelect.value;
            }

        } catch (error) {
            memoryEvidenceSelect.replaceChildren();

            const errorOption = document.createElement("option");
            errorOption.value = "";
            errorOption.textContent = "Unable to load evidence";

            memoryEvidenceSelect.appendChild(errorOption);

            showMemoryMessage(error.message, "error");

        } finally {
            memoryEvidenceSelect.disabled = false;
        }
    }


    // ==========================================
    // LOAD APPROVED VOLATILITY PLUGINS
    // ==========================================

    async function loadMemoryPlugins() {
        memoryPluginSelect.disabled = true;
        memoryPluginSelect.replaceChildren();

        const loadingOption = document.createElement("option");
        loadingOption.value = "";
        loadingOption.textContent = "Loading plugins...";

        memoryPluginSelect.appendChild(loadingOption);

        try {
            const data = await fetchMemoryJSON("/api/memory/plugins");

            memoryPluginSelect.replaceChildren();

            const placeholder = document.createElement("option");
            placeholder.value = "";
            placeholder.textContent = "Select a Volatility plugin";

            memoryPluginSelect.appendChild(placeholder);

            const pluginLabels = {
                "windows.info.Info": "Windows Information",
                "windows.pslist.PsList": "Process List",
                "windows.pstree.PsTree": "Process Tree",
                "windows.psscan.PsScan": "Process Scan",
                "windows.netscan.NetScan": "Network Scan",
                "windows.dlllist.DllList": "Loaded DLLs",
                "windows.malware.malfind.Malfind":
                    "Malfind - Suspicious Memory"
            };

            (data.plugins || []).forEach((plugin) => {
                const option = document.createElement("option");

                option.value = plugin;
                option.textContent = pluginLabels[plugin] || plugin;

                memoryPluginSelect.appendChild(option);
            });

            if (!data.plugins || data.plugins.length === 0) {
                placeholder.textContent =
                    "No approved plugins available";
            }

        } catch (error) {
            memoryPluginSelect.replaceChildren();

            const errorOption = document.createElement("option");
            errorOption.value = "";
            errorOption.textContent = "Unable to load plugins";

            memoryPluginSelect.appendChild(errorOption);

            showMemoryMessage(error.message, "error");

        } finally {
            memoryPluginSelect.disabled = false;
        }
    }


    // ==========================================
    // DISPLAY ANALYSIS RESULT
    // ==========================================

    function displayMemoryResult(analysis) {
        memoryResultSection.hidden = false;

        memoryResultId.textContent =
            analysis.analysis_id ?? analysis.id ?? "Not saved";

        memoryResultEvidence.textContent =
            analysis.filename
                ? `${analysis.filename} (#${analysis.evidence_id})`
                : `Evidence #${analysis.evidence_id ?? "Unknown"}`;

        memoryResultPlugin.textContent =
            analysis.plugin || "Unknown";

        const status = String(
            analysis.status || "UNKNOWN"
        ).toUpperCase();

        memoryResultStatus.textContent =
            status.replaceAll("_", " ");

        memoryResultStatus.className =
            `memory-status ${status.toLowerCase()}`;

        memoryOutput.textContent =
            analysis.output || "No plugin output was generated.";

        const errorText =
            analysis.error || analysis.message || "";

        memoryErrorContainer.hidden = !errorText;
        memoryError.textContent = errorText;

        memoryResultSection.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });
    }


    // ==========================================
    // RUN MEMORY ANALYSIS
    // ==========================================

    async function runMemoryAnalysis(event) {
        event.preventDefault();

        const evidenceId = Number(memoryEvidenceSelect.value);
        const plugin = memoryPluginSelect.value;

        if (!Number.isInteger(evidenceId) || evidenceId <= 0) {
            showMemoryMessage(
                "Please select registered memory evidence.",
                "error"
            );

            return;
        }

        if (!plugin) {
            showMemoryMessage(
                "Please select a Volatility plugin.",
                "error"
            );

            return;
        }

        const selectedOption =
            memoryEvidenceSelect.options[
                memoryEvidenceSelect.selectedIndex
            ];

        const integrity =
            selectedOption.dataset.integrity || "NOT_CHECKED";

        if (
            integrity === "COMPROMISED" ||
            integrity === "MISSING"
        ) {
            showMemoryMessage(
                `Analysis blocked: Evidence integrity status is ${integrity}.`,
                "error"
            );

            return;
        }

        runMemoryButton.disabled = true;
        runMemoryButton.textContent = "Analyzing...";

        showMemoryMessage(
            "Volatility 3 is analyzing the memory dump. This may take several minutes.",
            "info"
        );

        memoryResultSection.hidden = true;

        try {
            const data = await fetchMemoryJSON("/api/memory/analyze", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    evidence_id: evidenceId,
                    plugin: plugin,
                    timeout: 600
                })
            });

            displayMemoryResult(data);

            if (data.status === "COMPROMISED") {
                showMemoryMessage(
                    data.message ||
                    "Evidence integrity check failed. Analysis was blocked.",
                    "error"
                );

            } else if (data.success) {
                showMemoryMessage(
                    `Analysis completed successfully. Analysis ID: ${data.analysis_id}`,
                    "success"
                );

            } else {
                showMemoryMessage(
                    data.message ||
                    data.error ||
                    `Analysis status: ${data.status || "FAILED"}`,
                    "error"
                );
            }

            await loadMemoryHistory();
            await loadMemoryEvidence();

        } catch (error) {
            showMemoryMessage(
                error.message || "Memory analysis request failed.",
                "error"
            );

        } finally {
            runMemoryButton.disabled = false;
            runMemoryButton.textContent = "Run Memory Analysis";
        }
    }


    // ==========================================
    // LOAD MEMORY ANALYSIS HISTORY
    // ==========================================

    async function loadMemoryHistory() {
        const evidenceId = memoryEvidenceSelect.value;

        if (!evidenceId) {
            showTableMessage(
                memoryHistoryBody,
                7,
                "Select memory evidence to view its analysis history."
            );

            memoryAnalysisCount.textContent = "No evidence selected";
            return;
        }

        showTableMessage(
            memoryHistoryBody,
            7,
            "Loading analysis history..."
        );

        memoryAnalysisCount.textContent =
            "Loading analysis records...";

        refreshMemoryHistoryButton.disabled = true;

        try {
            const data = await fetchMemoryJSON(
                `/api/memory/analyses?evidence_id=${encodeURIComponent(evidenceId)}`
            );

            memoryHistoryBody.replaceChildren();

            const analyses = data.analyses || [];

            memoryAnalysisCount.textContent =
                `${analyses.length} analysis record(s)`;

            if (analyses.length === 0) {
                showTableMessage(
                    memoryHistoryBody,
                    7,
                    "No memory analysis records found for this evidence."
                );

                return;
            }

            analyses.forEach((record) => {
                const row = document.createElement("tr");

                row.appendChild(createCell(record.id));
                row.appendChild(createCell(record.evidence_id));
                row.appendChild(createCell(record.plugin));

                const statusCell = document.createElement("td");
                statusCell.appendChild(
                    createStatusLabel(record.status)
                );

                row.appendChild(statusCell);

                row.appendChild(
                    createCell(formatDate(record.started_at))
                );

                row.appendChild(
                    createCell(formatDate(record.completed_at))
                );

                const actionCell = document.createElement("td");
                const viewButton = document.createElement("button");

                viewButton.type = "button";
                viewButton.className =
                    "memory-button secondary memory-history-button";
                viewButton.textContent = "View Result";

                viewButton.addEventListener("click", () => {
                    loadMemoryAnalysisDetail(record.id, viewButton);
                });

                actionCell.appendChild(viewButton);
                row.appendChild(actionCell);

                memoryHistoryBody.appendChild(row);
            });

        } catch (error) {
            showTableMessage(
                memoryHistoryBody,
                7,
                error.message,
                true
            );

            memoryAnalysisCount.textContent =
                "Unable to load analysis history";

        } finally {
            refreshMemoryHistoryButton.disabled = false;
        }
    }


    // ==========================================
    // LOAD ONE SAVED ANALYSIS
    // ==========================================

    async function loadMemoryAnalysisDetail(analysisId, button) {
        button.disabled = true;
        button.textContent = "Loading...";

        try {
            const data = await fetchMemoryJSON(
                `/api/memory/analyses/${analysisId}`
            );

            displayMemoryResult(data.analysis);

            showMemoryMessage(
                `Loaded saved analysis #${analysisId}.`,
                "success"
            );

        } catch (error) {
            showMemoryMessage(error.message, "error");

        } finally {
            button.disabled = false;
            button.textContent = "View Result";
        }
    }


    // ==========================================
    // EVENT LISTENERS
    // ==========================================

    memoryAnalysisForm.addEventListener(
        "submit",
        runMemoryAnalysis
    );

    refreshMemoryButton.addEventListener("click", async () => {
        await loadMemoryEvidence();
        await loadMemoryPlugins();
        await loadMemoryHistory();
    });

    refreshMemoryHistoryButton.addEventListener(
        "click",
        loadMemoryHistory
    );

    memoryEvidenceSelect.addEventListener("change", () => {
        memoryEvidenceSelect.dataset.previousSelection =
            memoryEvidenceSelect.value;

        loadMemoryHistory();
    });


    // ==========================================
    // INITIAL MEMORY PAGE LOAD
    // ==========================================

    loadMemoryEvidence();
    loadMemoryPlugins();
}
