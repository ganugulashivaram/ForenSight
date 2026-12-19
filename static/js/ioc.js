
"use strict";

(() => {
    const root = document.getElementById("iocSection");

    if (!root) {
        return;
    }

    const role = root.dataset.role;
    const canEdit = ["ADMIN", "INVESTIGATOR"].includes(role);

    const messageBox = document.getElementById("iocMessage");
    const tableBody = document.getElementById("iocTableBody");

    const caseFilter = document.getElementById("iocCaseFilter");
    const searchInput = document.getElementById("iocSearch");
    const typeFilter = document.getElementById("iocTypeFilter");
    const severityFilter = document.getElementById("iocSeverityFilter");
    const statusFilter = document.getElementById("iocStatusFilter");

    const createForm = document.getElementById("iocCreateForm");
    const createCase = document.getElementById("iocCreateCase");

    const refreshButton = document.getElementById("iocRefreshButton");
    const exportButton = document.getElementById("iocExportButton");

    let cases = [];
    let indicators = [];
    let visibleIndicators = [];

    function showMessage(message, type = "info") {
        messageBox.textContent = message;
        messageBox.className = `ioc-message ${type}`;
        messageBox.hidden = false;
    }

    function clearMessage() {
        messageBox.textContent = "";
        messageBox.hidden = true;
    }

    async function apiRequest(url, options = {}) {
        const headers = new Headers(options.headers || {});

        headers.set("Accept", "application/json");

        if (options.body) {
            headers.set("Content-Type", "application/json");
        }

        const method = (options.method || "GET").toUpperCase();

        if (["POST", "PATCH", "PUT", "DELETE"].includes(method)) {
            const token = document.querySelector(
                'meta[name="csrf-token"]'
            )?.content;

            if (token) {
                headers.set("X-CSRFToken", token);
            }
        }

        const response = await fetch(url, {
            ...options,
            headers,
            credentials: "same-origin"
        });

        let data;

        try {
            data = await response.json();
        } catch {
            throw new Error("The server returned an invalid response.");
        }

        if (!response.ok || data.success === false) {
            throw new Error(
                data.error || data.message || `Request failed (${response.status}).`
            );
        }

        return data;
    }

    function createOption(value, label) {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = label;
        return option;
    }

    function populateCaseSelect(select, includeAll = false) {
        select.replaceChildren();

        if (includeAll) {
            select.appendChild(
                createOption("", "All accessible cases")
            );
        } else {
            select.appendChild(
                createOption("", "Select an investigation case")
            );
        }

        cases.forEach((item) => {
            const label = `${item.case_number} — ${item.title}`;
            select.appendChild(createOption(String(item.id), label));
        });
    }

    async function loadCases() {
        const data = await apiRequest("/api/cases?limit=200");

        cases = Array.isArray(data.cases) ? data.cases : [];

        populateCaseSelect(caseFilter, true);

        if (createCase) {
            populateCaseSelect(createCase, false);
        }
    }

    async function loadIndicators() {
        clearMessage();

        tableBody.replaceChildren();

        const selectedCase = caseFilter.value;
        const url = selectedCase
            ? `/api/ioc?case_id=${encodeURIComponent(selectedCase)}`
            : "/api/ioc";

        const data = await apiRequest(url);

        indicators = Array.isArray(data.indicators)
            ? data.indicators
            : [];

        applyFilters();
        updateStatistics();
    }

    function createCell(value, className = "") {
        const cell = document.createElement("td");
        cell.textContent = value ?? "—";

        if (className) {
            cell.className = className;
        }

        return cell;
    }

    function createSelect(options, currentValue, className) {
        const select = document.createElement("select");
        select.className = className;

        options.forEach(([value, label]) => {
            const option = createOption(value, label);
            option.selected = value === currentValue;
            select.appendChild(option);
        });

        return select;
    }

    const statusOptions = [
        ["NEW", "New"],
        ["INVESTIGATING", "Investigating"],
        ["CONFIRMED_MALICIOUS", "Confirmed malicious"],
        ["BENIGN", "Benign"],
        ["RESOLVED", "Resolved"]
    ];

    const severityOptions = [
        ["INFO", "Info"],
        ["LOW", "Low"],
        ["MEDIUM", "Medium"],
        ["HIGH", "High"],
        ["CRITICAL", "Critical"]
    ];

    function createActionCell(indicator) {
        const cell = document.createElement("td");

        if (!canEdit) {
            cell.textContent = "Read only";
            return cell;
        }

        const wrapper = document.createElement("div");
        wrapper.className = "ioc-row-actions";

        const statusSelect = createSelect(
            statusOptions,
            indicator.status,
            "ioc-row-select"
        );

        const severitySelect = createSelect(
            severityOptions,
            indicator.severity,
            "ioc-row-select"
        );

        const confidenceInput = document.createElement("input");
        confidenceInput.type = "number";
        confidenceInput.min = "0";
        confidenceInput.max = "100";
        confidenceInput.value = String(indicator.confidence);
        confidenceInput.className = "ioc-row-confidence";
        confidenceInput.setAttribute("aria-label", "Confidence");

        const saveButton = document.createElement("button");
        saveButton.type = "button";
        saveButton.className = "ioc-button small primary";
        saveButton.textContent = "Save";

        saveButton.addEventListener("click", async () => {
            const confidence = Number(confidenceInput.value);

            if (!Number.isInteger(confidence) ||
                confidence < 0 ||
                confidence > 100) {
                showMessage(
                    "Confidence must be a whole number from 0 to 100.",
                    "error"
                );
                return;
            }

            saveButton.disabled = true;

            try {
                await apiRequest(`/api/ioc/${indicator.id}`, {
                    method: "PATCH",
                    body: JSON.stringify({
                        status: statusSelect.value,
                        severity: severitySelect.value,
                        confidence
                    })
                });

                showMessage(
                    `IOC #${indicator.id} updated successfully.`,
                    "success"
                );

                await loadIndicators();

            } catch (error) {
                showMessage(error.message, "error");
            } finally {
                saveButton.disabled = false;
            }
        });

        wrapper.append(
            statusSelect,
            severitySelect,
            confidenceInput,
            saveButton
        );

        cell.appendChild(wrapper);

        return cell;
    }

    function renderTable(records) {
        tableBody.replaceChildren();

        if (records.length === 0) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 9;
            cell.className = "ioc-empty";
            cell.textContent = "No matching indicators found.";

            row.appendChild(cell);
            tableBody.appendChild(row);
            return;
        }

        records.forEach((indicator) => {
            const row = document.createElement("tr");

            row.appendChild(
                createCell(
                    `${indicator.case_number || ""} — ${indicator.case_title || ""}`
                )
            );

            row.appendChild(createCell(indicator.indicator_type));

            const valueCell = createCell(indicator.value, "ioc-value");
            row.appendChild(valueCell);

            row.appendChild(
                createCell(indicator.severity, `severity-${indicator.severity}`)
            );

            row.appendChild(createCell(indicator.status));

            row.appendChild(
                createCell(`${indicator.confidence}%`)
            );

            row.appendChild(createCell(indicator.source));

            row.appendChild(
                createCell(
                    indicator.created_at
                        ? new Date(indicator.created_at).toLocaleString()
                        : "—"
                )
            );

            row.appendChild(createActionCell(indicator));

            tableBody.appendChild(row);
        });
    }

    function applyFilters() {
        const search = searchInput.value.trim().toLowerCase();
        const type = typeFilter.value;
        const severity = severityFilter.value;
        const status = statusFilter.value;

        visibleIndicators = indicators.filter((item) => {
            const matchesSearch = !search || [
                item.value,
                item.case_number,
                item.case_title,
                item.analyst_notes,
                item.source
            ].some((value) =>
                String(value || "").toLowerCase().includes(search)
            );

            return matchesSearch &&
                (!type || item.indicator_type === type) &&
                (!severity || item.severity === severity) &&
                (!status || item.status === status);
        });

        renderTable(visibleIndicators);

        document.getElementById("iocResultCount").textContent =
            `${visibleIndicators.length} of ${indicators.length} records`;
    }

    function updateStatistics() {
        document.getElementById("iocTotalCount").textContent =
            String(indicators.length);

        document.getElementById("iocHighCount").textContent =
            String(indicators.filter((item) =>
                ["HIGH", "CRITICAL"].includes(item.severity)
            ).length);

        document.getElementById("iocMaliciousCount").textContent =
            String(indicators.filter((item) =>
                item.status === "CONFIRMED_MALICIOUS"
            ).length);

        document.getElementById("iocNewCount").textContent =
            String(indicators.filter((item) =>
                item.status === "NEW"
            ).length);
    }

    function csvSafe(value) {
        let text = String(value ?? "");

        if (/^[\s]*[=+\-@]/.test(text)) {
            text = `'${text}`;
        }

        return `"${text.replace(/"/g, '""')}"`;
    }

    function exportCSV() {
        const columns = [
            "case_number",
            "case_title",
            "indicator_type",
            "value",
            "severity",
            "status",
            "confidence",
            "source",
            "analyst_notes",
            "created_by",
            "created_at"
        ];

        const lines = [
            columns.join(","),
            ...visibleIndicators.map((item) =>
                columns.map((column) => csvSafe(item[column])).join(",")
            )
        ];

        const blob = new Blob(
            ["\uFEFF" + lines.join("\r\n")],
            { type: "text/csv;charset=utf-8;" }
        );

        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");

        link.href = url;
        link.download = "forensight_ioc_export.csv";

        document.body.appendChild(link);
        link.click();
        link.remove();

        URL.revokeObjectURL(url);
    }

    if (createForm) {
        createForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            clearMessage();

            const button = document.getElementById("iocCreateButton");
            button.disabled = true;

            const payload = {
                case_id: Number(createCase.value),
                indicator_type: document.getElementById("iocCreateType").value,
                value: document.getElementById("iocCreateValue").value.trim(),
                severity: document.getElementById("iocCreateSeverity").value,
                confidence: Number(
                    document.getElementById("iocCreateConfidence").value
                ),
                source: document.getElementById("iocCreateSource").value.trim(),
                analyst_notes: document.getElementById("iocCreateNotes").value
            };

            try {
                await apiRequest("/api/ioc", {
                    method: "POST",
                    body: JSON.stringify(payload)
                });

                createForm.reset();

                document.getElementById("iocCreateSeverity").value = "MEDIUM";
                document.getElementById("iocCreateConfidence").value = "50";
                document.getElementById("iocCreateSource").value = "MANUAL";

                if (payload.case_id) {
                    caseFilter.value = String(payload.case_id);
                }

                showMessage(
                    "Indicator registered successfully.",
                    "success"
                );

                await loadIndicators();

            } catch (error) {
                showMessage(error.message, "error");
            } finally {
                button.disabled = false;
            }
        });
    }

    refreshButton.addEventListener("click", async () => {
        refreshButton.disabled = true;

        try {
            await loadCases();
            await loadIndicators();
            showMessage("IOC records refreshed.", "success");
        } catch (error) {
            showMessage(error.message, "error");
        } finally {
            refreshButton.disabled = false;
        }
    });

    caseFilter.addEventListener("change", async () => {
        try {
            await loadIndicators();
        } catch (error) {
            showMessage(error.message, "error");
        }
    });

    [searchInput, typeFilter, severityFilter, statusFilter].forEach(
        (element) => {
            element.addEventListener("input", applyFilters);
            element.addEventListener("change", applyFilters);
        }
    );

    exportButton.addEventListener("click", exportCSV);

    async function initialize() {
        try {
            await loadCases();
            await loadIndicators();
        } catch (error) {
            showMessage(error.message, "error");

            tableBody.replaceChildren();

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 9;
            cell.className = "ioc-empty";
            cell.textContent = "Unable to load IOC records.";

            row.appendChild(cell);
            tableBody.appendChild(row);
        }
    }

    initialize();
})();
