// Narrow in-memory YAML adapter: change only selected step conditions.
package main
import("encoding/json";"fmt";"os";"gopkg.in/yaml.v3")
type Target struct { Job string `json:"job"`; Step int `json:"step"`; Condition string `json:"condition"` }
type Request struct {Content string `json:"content"`; Targets []Target `json:"targets"`}
func field(n *yaml.Node,key string)*yaml.Node {if n==nil||n.Kind!=yaml.MappingNode{return nil};for i:=0;i<len(n.Content);i+=2{if n.Content[i].Value==key{return n.Content[i+1]}};return nil}
func main(){var r Request;if e:=json.NewDecoder(os.Stdin).Decode(&r);e!=nil{panic(e)};var doc yaml.Node;if e:=yaml.Unmarshal([]byte(r.Content),&doc);e!=nil{panic(e)};if len(doc.Content)!=1{panic("invalid document")}
 for _,t:=range r.Targets {job:=field(field(doc.Content[0],"jobs"),t.Job);steps:=field(job,"steps");if steps==nil||steps.Kind!=yaml.SequenceNode||t.Step<0||t.Step>=len(steps.Content){panic("invalid local step")};step:=steps.Content[t.Step];n:=field(step,"if");if n==nil{step.Content=append(step.Content,&yaml.Node{Kind:yaml.ScalarNode,Tag:"!!str",Value:"if"},&yaml.Node{Kind:yaml.ScalarNode,Tag:"!!str",Value:t.Condition})}else{*n=yaml.Node{Kind:yaml.ScalarNode,Tag:"!!str",Value:t.Condition}}}
 b,e:=yaml.Marshal(&doc);if e!=nil{panic(e)};if e=json.NewEncoder(os.Stdout).Encode(map[string]string{"content":string(b)});e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}
}
