package io.risk;

import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes read-only access to the team-scoped audit log.
 */
@RestController
@RequestMapping("/api/audit")
public class AuditController {
    private final AuditService audit;
    private final UserContext userContext;

    AuditController(AuditService audit, UserContext userContext) {
        this.audit = audit;
        this.userContext = userContext;
    }

    @GetMapping
    public List<Map<String, Object>> list() {
        return audit.list(userContext.current());
    }
}
